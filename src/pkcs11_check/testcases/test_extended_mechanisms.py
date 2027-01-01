"""Tests for mechanisms that lack dedicated roundtrip coverage.

Phase 4.1: High-priority mechanism roundtrip tests for:
- CKM_SHAKE_128 / CKM_SHAKE_256 -- XOF digest (requires C_DigestXof* functions)
- CKM_SHA512_224 / CKM_SHA512_256 -- Truncated SHA-512 variants
- CKM_AES_KEY_WRAP_KWP -- AES Key Wrap with Padding
- CKM_KMAC128 / CKM_KMAC256 -- Keccak MAC (numbers of the v3.3 draft, or a vendor's own)
- CKM_ML_DSA_EXTERNAL_MU -- External message update PQC sign
"""

from __future__ import annotations

import hashlib
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any

import pytest

from pkcs11_check.raw.draft33 import CKM_KMAC128, CKM_KMAC256, CKM_SHAKE_128, CKM_SHAKE_256
from pkcs11_check.raw.pack import mech_kmac
from pkcs11_check.raw.recipes import (
    destroy_quietly,
    digest_single,
    sign_single,
    verify_single,
    wrap_key,
)
from pkcs11_check.raw.rv import CkrAssertionError
from pkcs11_check.raw.types_std import (
    CKA_CLASS,
    CKA_DECRYPT,
    CKA_ENCRYPT,
    CKA_EXTRACTABLE,
    CKA_KEY_TYPE,
    CKA_SENSITIVE,
    CKA_SIGN,
    CKA_TOKEN,
    CKA_UNWRAP,
    CKA_VERIFY,
    CKA_WRAP,
    CKF_SIGN,
    CKK_AES,
    CKK_GENERIC_SECRET,
    CKM,
    CKM_AES_KEY_WRAP_KWP,
    CKM_ML_DSA_EXTERNAL_MU,
    CKM_ML_DSA_KEY_PAIR_GEN,
    CKM_SHA512_224,
    CKM_SHA512_256,
    CKO_SECRET_KEY,
    CKP_ML_DSA_65,
)
from pkcs11_check.testcases._draft import draft_mechanism_or_skip
from pkcs11_check.testcases._genuine_data import require_verified
from pkcs11_check.testcases._keccak import kmac
from pkcs11_check.testcases._key_pairs import gen_pqc_keypair
from pkcs11_check.testcases._local_verify import (
    fail_own_ml_dsa_verify,
    read_value_if_given,
    require_ml_dsa_signature,
)
from pkcs11_check.testcases._signature_policy import require_rejected, vendor_code_xfails
from pkcs11_check.testcases._usable_sizes import ML_DSA, gen_aes_key, key_size
from pkcs11_check.testcases._wrap_keys import check_same_key
from pkcs11_check.testcases._xof import Xof
from pkcs11_check.testcases.conftest import (
    CIPHER_OP_RUNTIME_REJECT_RVS,
    KEYPAIR_RUNTIME_REJECT_RVS,
    assert_correct,
    import_secret_key_negotiated,
    unwrap_key_for_mechanism_roundtrip,
    xfail_if_known_ckr,
)

pytestmark = [pytest.mark.full, pytest.mark.key_is_a_means]


@dataclass(frozen=True)
class _ShakeXofCase:
    mechanism: CKM
    software: Callable[[bytes], Any]
    single_output_len: int
    extract_len: int
    final_len: int


_SHAKE_XOF_CASES = (
    pytest.param(_ShakeXofCase(CKM_SHAKE_128, hashlib.shake_128, 32, 13, 19), id="SHAKE_128"),
    pytest.param(_ShakeXofCase(CKM_SHAKE_256, hashlib.shake_256, 64, 23, 41), id="SHAKE_256"),
)


class TestSHAKEDigest:
    """CKM_SHAKE_128 and CKM_SHAKE_256 with the C_DigestXof functions (draft of PKCS#11 3.3).

    With one part and with several, compared with hashlib. The rules for the calls are in
    ``test_xof_digest.py``.
    """

    @pytest.mark.needs_function("C_DigestXofInit")
    @pytest.mark.needs_function("C_DigestXofUpdate")
    @pytest.mark.needs_function("C_DigestXofFinal")
    @pytest.mark.parametrize("case", _SHAKE_XOF_CASES)
    def test_single_shot_matches_hashlib(self, p11_raw_session: Any, case: _ShakeXofCase) -> None:
        rs = p11_raw_session
        mechanism = draft_mechanism_or_skip(rs, case.mechanism)
        data = b"pkcs11-check SHAKE XOF single-shot KAT"
        output = Xof(rs, mechanism).feed(data).final(case.single_output_len)
        assert_correct(
            actual=output,
            expected=case.software(data).digest(case.single_output_len),
            label=f"{mechanism}: output in one part",
            operation="C_DigestXofFinal",
            mechanism=str(mechanism),
        )

    @pytest.mark.needs_function("C_DigestXofInit")
    @pytest.mark.needs_function("C_DigestXofUpdate")
    @pytest.mark.needs_function("C_DigestXofExtract")
    @pytest.mark.needs_function("C_DigestXofFinal")
    @pytest.mark.parametrize("case", _SHAKE_XOF_CASES)
    def test_multipart_matches_hashlib(self, p11_raw_session: Any, case: _ShakeXofCase) -> None:
        rs = p11_raw_session
        mechanism = draft_mechanism_or_skip(rs, case.mechanism)
        parts = (b"pkcs11-check ", b"SHAKE XOF ", b"multipart KAT")
        xof = Xof(rs, mechanism).feed(*parts)
        output = xof.extract(case.extract_len) + xof.final(case.final_len)
        assert_correct(
            actual=output,
            expected=case.software(b"".join(parts)).digest(case.extract_len + case.final_len),
            label=f"{mechanism}: output in parts",
            operation="C_DigestXofFinal",
            mechanism=str(mechanism),
        )


class TestSHA512Truncated:
    """CKM_SHA512_224 and CKM_SHA512_256 truncated SHA-512 digests."""

    def test_sha512_224_cross_verify(self, p11_raw_session: Any) -> None:
        rs = p11_raw_session
        if not rs.has_mechanism("SHA512_224"):
            pytest.skip("CKM_SHA512_224 not supported")
        data = b"SHA-512/224 cross-verification test data"
        p11_digest = digest_single(rs.raw, rs.sh, CKM_SHA512_224, data)
        expected = hashlib.new("sha512_224", data).digest()
        assert p11_digest == expected

    def test_sha512_224_empty_data(self, p11_raw_session: Any) -> None:
        rs = p11_raw_session
        if not rs.has_mechanism("SHA512_224"):
            pytest.skip("CKM_SHA512_224 not supported")
        p11_digest = digest_single(rs.raw, rs.sh, CKM_SHA512_224, b"")
        expected = hashlib.new("sha512_224", b"").digest()
        assert p11_digest == expected
        assert len(p11_digest) == 28

    def test_sha512_256_cross_verify(self, p11_raw_session: Any) -> None:
        rs = p11_raw_session
        if not rs.has_mechanism("SHA512_256"):
            pytest.skip("CKM_SHA512_256 not supported")
        data = b"SHA-512/256 cross-verification test data"
        p11_digest = digest_single(rs.raw, rs.sh, CKM_SHA512_256, data)
        expected = hashlib.new("sha512_256", data).digest()
        assert p11_digest == expected

    def test_sha512_256_empty_data(self, p11_raw_session: Any) -> None:
        rs = p11_raw_session
        if not rs.has_mechanism("SHA512_256"):
            pytest.skip("CKM_SHA512_256 not supported")
        p11_digest = digest_single(rs.raw, rs.sh, CKM_SHA512_256, b"")
        expected = hashlib.new("sha512_256", b"").digest()
        assert p11_digest == expected
        assert len(p11_digest) == 32

    def test_sha512_224_deterministic(self, p11_raw_session: Any) -> None:
        rs = p11_raw_session
        if not rs.has_mechanism("SHA512_224"):
            pytest.skip("CKM_SHA512_224 not supported")
        data = b"deterministic SHA-512/224 test"
        d1 = digest_single(rs.raw, rs.sh, CKM_SHA512_224, data)
        d2 = digest_single(rs.raw, rs.sh, CKM_SHA512_224, data)
        assert d1 == d2

    def test_sha512_256_deterministic(self, p11_raw_session: Any) -> None:
        rs = p11_raw_session
        if not rs.has_mechanism("SHA512_256"):
            pytest.skip("CKM_SHA512_256 not supported")
        data = b"deterministic SHA-512/256 test"
        d1 = digest_single(rs.raw, rs.sh, CKM_SHA512_256, data)
        d2 = digest_single(rs.raw, rs.sh, CKM_SHA512_256, data)
        assert d1 == d2


class TestAESKeyWrapKWP:
    """CKM_AES_KEY_WRAP_KWP -- AES Key Wrap with Padding (NIST SP 800-38F)."""

    def test_wrap_unwrap_roundtrip(self, p11_raw_session: Any, p11_config: Any) -> None:
        rs = p11_raw_session
        if not rs.has_mechanism("AES_KEY_WRAP_KWP"):
            pytest.skip("CKM_AES_KEY_WRAP_KWP not supported")

        wrapping_key = gen_aes_key(
            rs.raw,
            rs.sh,
            256,
            attrs={
                CKA_WRAP: True,
                CKA_UNWRAP: True,
                CKA_ENCRYPT: True,
                CKA_DECRYPT: True,
                CKA_TOKEN: False,
            },
        )

        target_key = gen_aes_key(
            rs.raw,
            rs.sh,
            128,
            attrs={CKA_EXTRACTABLE: True, CKA_SENSITIVE: False, CKA_TOKEN: False},
        )
        unwrapped_h = 0
        try:
            wrapped = wrap_key(
                rs.raw,
                rs.sh,
                wrapping_key,
                target_key,
                CKM_AES_KEY_WRAP_KWP,
                output_size_hint=64,  # KWP overhead: 8-byte ICV + up to 15 bytes padding
            )
            assert len(wrapped) > 0, "wrap_key returned empty output"

            unwrapped_h = unwrap_key_for_mechanism_roundtrip(
                rs,
                p11_config,
                unwrapping_key=wrapping_key,
                wrapped_key=wrapped,
                mechanism=CKM_AES_KEY_WRAP_KWP,
                attrs={
                    CKA_CLASS: CKO_SECRET_KEY,
                    CKA_KEY_TYPE: CKK_AES,
                    CKA_EXTRACTABLE: True,
                    CKA_SENSITIVE: False,
                    CKA_TOKEN: False,
                    CKA_ENCRYPT: True,
                },
                purpose="AES-KWP wrap/unwrap roundtrip",
            )
            check_same_key(rs, target_key, unwrapped_h, "CKM_AES_KEY_WRAP_KWP")
        finally:
            if unwrapped_h:
                destroy_quietly(rs.raw, rs.sh, unwrapped_h)
            destroy_quietly(rs.raw, rs.sh, target_key)
            destroy_quietly(rs.raw, rs.sh, wrapping_key)

    def test_wrap_unwrap_256bit_key(self, p11_raw_session: Any, p11_config: Any) -> None:
        rs = p11_raw_session
        if not rs.has_mechanism("AES_KEY_WRAP_KWP"):
            pytest.skip("CKM_AES_KEY_WRAP_KWP not supported")

        wrapping_key = gen_aes_key(
            rs.raw,
            rs.sh,
            256,
            attrs={
                CKA_WRAP: True,
                CKA_UNWRAP: True,
                CKA_TOKEN: False,
            },
        )

        target_key = gen_aes_key(
            rs.raw,
            rs.sh,
            256,
            attrs={CKA_EXTRACTABLE: True, CKA_SENSITIVE: False, CKA_TOKEN: False},
        )
        unwrapped_h = 0
        try:
            wrapped = wrap_key(
                rs.raw,
                rs.sh,
                wrapping_key,
                target_key,
                CKM_AES_KEY_WRAP_KWP,
                output_size_hint=64,  # KWP overhead: 8-byte ICV + up to 15 bytes padding
            )
            assert len(wrapped) > 0

            unwrapped_h = unwrap_key_for_mechanism_roundtrip(
                rs,
                p11_config,
                unwrapping_key=wrapping_key,
                wrapped_key=wrapped,
                mechanism=CKM_AES_KEY_WRAP_KWP,
                attrs={
                    CKA_CLASS: CKO_SECRET_KEY,
                    CKA_KEY_TYPE: CKK_AES,
                    CKA_EXTRACTABLE: True,
                    CKA_SENSITIVE: False,
                    CKA_TOKEN: False,
                },
                purpose="AES-KWP 256-bit wrap/unwrap roundtrip",
            )
            check_same_key(rs, target_key, unwrapped_h, "CKM_AES_KEY_WRAP_KWP")
        finally:
            if unwrapped_h:
                destroy_quietly(rs.raw, rs.sh, unwrapped_h)
            destroy_quietly(rs.raw, rs.sh, target_key)
            destroy_quietly(rs.raw, rs.sh, wrapping_key)


class TestKMAC:
    """KMAC128 and KMAC256 make a MAC and verify it (NIST SP 800-185).

    Each with its full and with a shorter length. More is in ``test_kmac.py``.
    """

    def _run_roundtrip(self, rs: Any, mechanism: CKM, own_name: str, mac_len: int) -> None:
        offered = draft_mechanism_or_skip(rs, mechanism, own_name, use=CKF_SIGN)
        name = str(offered)
        attrs = {CKA_SIGN: True, CKA_VERIFY: True, CKA_TOKEN: False}
        value, custom = bytes(range(32)), b"pkcs11-check"
        data = b"pkcs11-check KMAC parameterized signing"
        key = import_secret_key_negotiated(
            rs, CKK_GENERIC_SECRET, value, attrs=attrs, purpose="KMAC key"
        )
        param = mech_kmac(offered, key_handle=key, mac_len=mac_len, customization=custom)
        call = (rs.raw, rs.sh, key, offered)
        try:
            mac = sign_single(*call, data, mech_param=param, output_size_hint=mac_len)
            strength = 128 if mechanism is CKM_KMAC128 else 256
            assert_correct(
                actual=mac,
                expected=kmac(strength, value, data, mac_len, custom),
                label=f"{name}: MAC of {mac_len} bytes",
                operation="C_Sign",
                mechanism=name,
            )
            verified = verify_single(*call, data, mac, mech_param=param)
            require_verified(verified, mechanism=offered)
            changed = mac[:-1] + bytes([mac[-1] ^ 0x01])
            for what, text, value_of_mac in (
                ("a changed KMAC", data, changed),
                ("a KMAC over changed data", data + b"!", mac),
            ):
                with vendor_code_xfails(what, mechanism=name):
                    taken = verify_single(*call, text, value_of_mac, mech_param=param)
                require_rejected(taken, what=what, mechanism=name)
        except CkrAssertionError as exc:
            xfail_if_known_ckr(exc, CIPHER_OP_RUNTIME_REJECT_RVS, f"{name} is not operational")
            raise
        finally:
            destroy_quietly(rs.raw, rs.sh, key)

    def test_kmac_128_sign_roundtrip(self, p11_raw_session: Any) -> None:
        self._run_roundtrip(p11_raw_session, CKM_KMAC128, "KMAC_128", 32)

    def test_kmac_256_sign_roundtrip(self, p11_raw_session: Any) -> None:
        self._run_roundtrip(p11_raw_session, CKM_KMAC256, "KMAC_256", 64)

    def test_kmac_128_short_output_roundtrip(self, p11_raw_session: Any) -> None:
        self._run_roundtrip(p11_raw_session, CKM_KMAC128, "KMAC_128", 16)

    def test_kmac_256_short_output_roundtrip(self, p11_raw_session: Any) -> None:
        self._run_roundtrip(p11_raw_session, CKM_KMAC256, "KMAC_256", 32)


_EXTERNAL_MU_SAMPLE = bytes(range(64))


def _generate_external_mu_mldsa_keypair(rs: Any) -> tuple[int, int]:
    return gen_pqc_keypair(
        rs.raw,
        rs.sh,
        int(CKM_ML_DSA_KEY_PAIR_GEN),
        CKP_ML_DSA_65,
        {CKA_VERIFY: True, CKA_TOKEN: False},
        {CKA_SIGN: True, CKA_TOKEN: False},
    )


def _external_mu_sign_verify_roundtrip(rs: Any) -> None:
    pub_key = 0
    priv_key = 0
    try:
        try:
            pub_key, priv_key = _generate_external_mu_mldsa_keypair(rs)
        except AssertionError as exc:
            xfail_if_known_ckr(
                exc,
                KEYPAIR_RUNTIME_REJECT_RVS,
                "CKM_ML_DSA_KEY_PAIR_GEN for ExternalMu not operational",
            )

        try:
            signature = sign_single(
                rs.raw,
                rs.sh,
                priv_key,
                int(CKM_ML_DSA_EXTERNAL_MU),
                _EXTERNAL_MU_SAMPLE,
            )
        except AssertionError as exc:
            xfail_if_known_ckr(
                exc,
                CIPHER_OP_RUNTIME_REJECT_RVS,
                "CKM_ML_DSA_EXTERNAL_MU sign not operational",
            )

        host_verified = require_ml_dsa_signature(
            key_size(ML_DSA, pub_key),
            read_value_if_given(rs, pub_key, label="ML-DSA public key"),
            _EXTERNAL_MU_SAMPLE,
            signature,
            is_mu=True,
            label="CKM_ML_DSA_EXTERNAL_MU",
            mechanism="CKM_ML_DSA_EXTERNAL_MU",
            key_from="CKA_VALUE",
        )
        verified = verify_single(
            rs.raw,
            rs.sh,
            pub_key,
            int(CKM_ML_DSA_EXTERNAL_MU),
            _EXTERNAL_MU_SAMPLE,
            signature,
        )
        if not verified:
            fail_own_ml_dsa_verify(
                label="CKM_ML_DSA_EXTERNAL_MU",
                mechanism="CKM_ML_DSA_EXTERNAL_MU",
                host_verified=host_verified,
            )

        tampered_mu = _EXTERNAL_MU_SAMPLE[:-1] + bytes([_EXTERNAL_MU_SAMPLE[-1] ^ 0x01])
        try:
            with vendor_code_xfails(
                "a signature under a changed mu", mechanism="CKM_ML_DSA_EXTERNAL_MU"
            ):
                tampered_verified = verify_single(
                    rs.raw,
                    rs.sh,
                    pub_key,
                    int(CKM_ML_DSA_EXTERNAL_MU),
                    tampered_mu,
                    signature,
                )
        except AssertionError as exc:
            xfail_if_known_ckr(
                exc,
                CIPHER_OP_RUNTIME_REJECT_RVS,
                "tampered CKM_ML_DSA_EXTERNAL_MU rejected with non-spec CKR",
            )
        else:
            require_rejected(
                tampered_verified,
                what="a signature under a changed mu",
                mechanism="CKM_ML_DSA_EXTERNAL_MU",
            )
    finally:
        if pub_key:
            destroy_quietly(rs.raw, rs.sh, pub_key)
        if priv_key:
            destroy_quietly(rs.raw, rs.sh, priv_key)


class TestMLDSAExternalMU:
    """CKM_ML_DSA_EXTERNAL_MU -- ExternalMu PQC sign/verify (v3.3 draft).

    ExternalMu-ML-DSA accepts a precomputed 64-byte message representative mu
    instead of hashing the message on-token. The mu value is normally computed
    by FIPS 204 algorithms 7/8 and supplied directly to single-part sign/verify.
    """

    def test_external_mu_sign_verify_with_dummy_mu(self, p11_raw_session: Any) -> None:
        rs = p11_raw_session
        draft_mechanism_or_skip(rs, CKM_ML_DSA_EXTERNAL_MU, use=CKF_SIGN)
        if not rs.has_mechanism("ML_DSA_KEY_PAIR_GEN"):
            pytest.skip("CKM_ML_DSA_KEY_PAIR_GEN not supported for EXTERNAL_MU test")

        _external_mu_sign_verify_roundtrip(rs)
