"""Post-quantum signature tests - ML-DSA (FIPS 204) and SLH-DSA (FIPS 205).

All tests require PKCS#11 v3.2 interface.  Auto-skips on v3.1 and earlier.
Uses the raw PKCS#11 API via pkcs11_check.raw.
"""

from __future__ import annotations

from typing import Any

import pytest

from pkcs11_check.classification import fail_as
from pkcs11_check.compliance import ComplianceLevel, note
from pkcs11_check.raw.api import ckm_name
from pkcs11_check.raw.pack import attr_ulong
from pkcs11_check.raw.pack_mechanisms import mech_sign_context
from pkcs11_check.raw.recipes import destroy_quietly, read_attributes, sign_single, verify_single
from pkcs11_check.raw.rv import CkrAssertionError, ckr_name
from pkcs11_check.raw.types_std import (
    CKA_CLASS,
    CKA_KEY_TYPE,
    CKA_PARAMETER_SET,
    CKA_SIGN,
    CKA_TOKEN,
    CKA_VERIFY,
    CKH_DETERMINISTIC_REQUIRED,
    CKH_HEDGE_PREFERRED,
    CKH_HEDGE_REQUIRED,
    CKK_ML_DSA,
    CKK_SLH_DSA,
    CKM_ML_DSA,
    CKM_ML_DSA_KEY_PAIR_GEN,
    CKM_SLH_DSA,
    CKM_SLH_DSA_KEY_PAIR_GEN,
    CKO_PRIVATE_KEY,
    CKO_PUBLIC_KEY,
    CKP_ML_DSA_44,
    CKP_ML_DSA_65,
    CKP_ML_DSA_87,
    CKP_SLH_DSA_SHA2_128F,
    CKP_SLH_DSA_SHA2_128S,
    CKP_SLH_DSA_SHA2_256F,
    CKR_ARGUMENTS_BAD,
    CKR_DEVICE_ERROR,
    CKR_FUNCTION_FAILED,
    CKR_FUNCTION_NOT_SUPPORTED,
    CKR_GENERAL_ERROR,
    CKR_MECHANISM_INVALID,
    CKR_MECHANISM_PARAM_INVALID,
)
from pkcs11_check.testcases._attribute_values import MISSING_ATTRIBUTE, attr_or_record
from pkcs11_check.testcases._genuine_data import require_verified
from pkcs11_check.testcases._key_forms import gen_keypair
from pkcs11_check.testcases._key_pairs import gen_pqc_keypair
from pkcs11_check.testcases._local_verify import (
    fail_own_ml_dsa_verify,
    read_value_if_given,
    require_ml_dsa_signature,
)
from pkcs11_check.testcases._signature_policy import require_rejected, vendor_code_xfails
from pkcs11_check.testcases._usable_sizes import ML_DSA, key_size
from pkcs11_check.testcases.conftest import (
    CIPHER_OP_RUNTIME_REJECT_RVS,
    KEYPAIR_RUNTIME_REJECT_RVS,
    assert_correct,
    is_known_error,
    skip_refused,
    xfail_if_known_ckr,
)

pytestmark = [pytest.mark.pqc, pytest.mark.key_is_a_means]

_PLAINTEXT = b"post-quantum signature test message 2026"

# Phase 5 P1b: produce-leg "advertised but not operational" reject sets. Only a
# known clean CKR -> xfail; a non-CKR Python error propagates. The dependent
# verify leg is left unguarded (self-contradiction stays a hard failure).
_PQC_SIGN_REJECT_RVS = CIPHER_OP_RUNTIME_REJECT_RVS
_PQC_KEYGEN_REJECT_RVS = KEYPAIR_RUNTIME_REJECT_RVS


def _skip_if_no(rs: Any, mech_name: str) -> None:
    if not rs.has_mechanism(mech_name):
        pytest.skip(f"{mech_name} not supported by module")


_VERIFIES = {CKA_VERIFY: True, CKA_TOKEN: False}
_SIGNS = {CKA_SIGN: True, CKA_TOKEN: False}


def _generate_ml_dsa_keypair(rs: Any, param_set: int | None = None) -> tuple[int, int]:
    # Default to ML-DSA-65 (NIST security category 3)
    if param_set is None:
        return gen_pqc_keypair(
            rs.raw, rs.sh, CKM_ML_DSA_KEY_PAIR_GEN, CKP_ML_DSA_65, _VERIFIES, _SIGNS
        )
    return gen_keypair(
        rs.raw,
        rs.sh,
        CKM_ML_DSA_KEY_PAIR_GEN,
        pub_base=[attr_ulong(CKA_PARAMETER_SET, param_set)],
        priv_base=[],
        public_attrs=_VERIFIES,
        private_attrs=_SIGNS,
        pub_skip={CKA_PARAMETER_SET},
    )


def _generate_slh_dsa_keypair(rs: Any, param_set: int | None = None) -> tuple[int, int]:
    # Default to SLH-DSA-SHA2-128s (small signatures, security category 1)
    if param_set is None:
        return gen_pqc_keypair(
            rs.raw, rs.sh, CKM_SLH_DSA_KEY_PAIR_GEN, CKP_SLH_DSA_SHA2_128S, _VERIFIES, _SIGNS
        )
    return gen_keypair(
        rs.raw,
        rs.sh,
        CKM_SLH_DSA_KEY_PAIR_GEN,
        pub_base=[attr_ulong(CKA_PARAMETER_SET, param_set)],
        priv_base=[],
        public_attrs=_VERIFIES,
        private_attrs=_SIGNS,
        pub_skip={CKA_PARAMETER_SET},
    )


def _sign_or_xfail(rs: Any, private_key: int, mechanism: int) -> bytes:
    try:
        return sign_single(rs.raw, rs.sh, private_key, mechanism, _PLAINTEXT)
    except CkrAssertionError as exc:
        xfail_if_known_ckr(
            exc,
            _PQC_SIGN_REJECT_RVS,
            f"Advertised {ckm_name(mechanism)} sign operation is not operational",
        )
        raise


class TestMLDSAKeyGeneration:
    """ML-DSA key generation tests."""

    def test_ml_dsa_keypair_gen(self, p11_raw_session: Any) -> None:
        """Generate an ML-DSA key pair."""
        rs = p11_raw_session
        _skip_if_no(rs, "ML_DSA")
        pub, priv = _generate_ml_dsa_keypair(rs)
        try:
            assert pub != 0
            assert priv != 0
        finally:
            destroy_quietly(rs.raw, rs.sh, pub)
            destroy_quietly(rs.raw, rs.sh, priv)

    def test_ml_dsa_keypair_classes(self, p11_raw_session: Any) -> None:
        """ML-DSA public key is PublicKey, private is PrivateKey."""
        rs = p11_raw_session
        _skip_if_no(rs, "ML_DSA")
        pub, priv = _generate_ml_dsa_keypair(rs)
        try:
            pub_cls = attr_or_record(
                read_attributes(rs.raw, rs.sh, pub, [CKA_CLASS]),
                CKA_CLASS,
                label="ML_DSA:public CKA_CLASS readback",
                reason="not_operational",
                inherit_mechanism=False,
            )
            priv_cls = attr_or_record(
                read_attributes(rs.raw, rs.sh, priv, [CKA_CLASS]),
                CKA_CLASS,
                label="ML_DSA:private CKA_CLASS readback",
                reason="not_operational",
                inherit_mechanism=False,
            )
            if pub_cls is not MISSING_ATTRIBUTE:
                assert_correct(
                    actual=pub_cls,
                    expected=CKO_PUBLIC_KEY,
                    label="ML_DSA:public CKA_CLASS readback",
                    operation="C_GetAttributeValue",
                    inherit_mechanism=False,
                    kind="metadata",
                )
            if priv_cls is not MISSING_ATTRIBUTE:
                assert_correct(
                    actual=priv_cls,
                    expected=CKO_PRIVATE_KEY,
                    label="ML_DSA:private CKA_CLASS readback",
                    operation="C_GetAttributeValue",
                    inherit_mechanism=False,
                    kind="metadata",
                )
        finally:
            destroy_quietly(rs.raw, rs.sh, pub)
            destroy_quietly(rs.raw, rs.sh, priv)

    def test_ml_dsa_keypair_key_type(self, p11_raw_session: Any) -> None:
        """ML-DSA keys report correct key type."""
        rs = p11_raw_session
        _skip_if_no(rs, "ML_DSA")
        pub, priv = _generate_ml_dsa_keypair(rs)
        try:
            pub_kt = attr_or_record(
                read_attributes(rs.raw, rs.sh, pub, [CKA_KEY_TYPE]),
                CKA_KEY_TYPE,
                label="ML_DSA:public CKA_KEY_TYPE readback",
                reason="not_operational",
                inherit_mechanism=False,
            )
            priv_kt = attr_or_record(
                read_attributes(rs.raw, rs.sh, priv, [CKA_KEY_TYPE]),
                CKA_KEY_TYPE,
                label="ML_DSA:private CKA_KEY_TYPE readback",
                reason="not_operational",
                inherit_mechanism=False,
            )
            if pub_kt is not MISSING_ATTRIBUTE:
                assert_correct(
                    actual=pub_kt,
                    expected=CKK_ML_DSA,
                    label="ML_DSA:public CKA_KEY_TYPE readback",
                    operation="C_GetAttributeValue",
                    inherit_mechanism=False,
                    kind="metadata",
                )
            if priv_kt is not MISSING_ATTRIBUTE:
                assert_correct(
                    actual=priv_kt,
                    expected=CKK_ML_DSA,
                    label="ML_DSA:private CKA_KEY_TYPE readback",
                    operation="C_GetAttributeValue",
                    inherit_mechanism=False,
                    kind="metadata",
                )
        finally:
            destroy_quietly(rs.raw, rs.sh, pub)
            destroy_quietly(rs.raw, rs.sh, priv)

    @pytest.mark.parametrize(
        "param_set",
        [CKP_ML_DSA_44, CKP_ML_DSA_65, CKP_ML_DSA_87],
        ids=["ML_DSA_44", "ML_DSA_65", "ML_DSA_87"],
    )
    def test_ml_dsa_keypair_parameter_set(self, p11_raw_session: Any, param_set: int) -> None:
        """A key with an explicit parameter set has this set, and its signatures their length.

        `KeyStrength` compares both, here and in every test that makes such a key.
        """
        rs = p11_raw_session
        _skip_if_no(rs, "ML_DSA")
        try:
            pub, priv = _generate_ml_dsa_keypair(rs, param_set=param_set)
        except CkrAssertionError as exc:
            if not is_known_error(exc, _PQC_KEYGEN_REJECT_RVS):
                raise
            skip_refused(
                exc.rv,
                f"Module does not support CKA_PARAMETER_SET={param_set}",
                label=f"ML_DSA key pair with CKA_PARAMETER_SET={param_set}",
                operation="C_GenerateKeyPair",
                mechanism="CKM_ML_DSA_KEY_PAIR_GEN",
            )
        try:
            assert pub != 0 and priv != 0
            _sign_or_xfail(rs, priv, CKM_ML_DSA)
        finally:
            destroy_quietly(rs.raw, rs.sh, pub)
            destroy_quietly(rs.raw, rs.sh, priv)


class TestMLDSASignVerify:
    """ML-DSA sign/verify round-trip tests."""

    def test_sign_and_verify(self, p11_raw_session: Any) -> None:
        """ML-DSA sign + verify round-trip."""
        rs = p11_raw_session
        _skip_if_no(rs, "ML_DSA")
        pub, priv = _generate_ml_dsa_keypair(rs)
        try:
            try:
                sig = sign_single(rs.raw, rs.sh, priv, CKM_ML_DSA, _PLAINTEXT)
            except CkrAssertionError as exc:
                xfail_if_known_ckr(exc, _PQC_SIGN_REJECT_RVS, "CKM_ML_DSA sign not operational")
                raise
            host_verified = require_ml_dsa_signature(
                key_size(ML_DSA, pub),
                read_value_if_given(rs, pub, label="ML-DSA public key"),
                _PLAINTEXT,
                sig,
                label="ML_DSA:sign",
                mechanism="CKM_ML_DSA",
                key_from="CKA_VALUE",
            )
            if not verify_single(rs.raw, rs.sh, pub, CKM_ML_DSA, _PLAINTEXT, sig):
                fail_own_ml_dsa_verify(
                    label="ML_DSA:sign", mechanism="CKM_ML_DSA", host_verified=host_verified
                )
        finally:
            destroy_quietly(rs.raw, rs.sh, pub)
            destroy_quietly(rs.raw, rs.sh, priv)

    def test_tampered_message_fails_verification(self, p11_raw_session: Any) -> None:
        """Tampered message fails ML-DSA verification."""
        rs = p11_raw_session
        _skip_if_no(rs, "ML_DSA")
        pub, priv = _generate_ml_dsa_keypair(rs)
        try:
            try:
                sig = sign_single(rs.raw, rs.sh, priv, CKM_ML_DSA, _PLAINTEXT)
            except CkrAssertionError as exc:
                xfail_if_known_ckr(exc, _PQC_SIGN_REJECT_RVS, "CKM_ML_DSA sign not operational")
                raise
            tampered = _PLAINTEXT[:-1] + bytes([_PLAINTEXT[-1] ^ 0xFF])
            try:
                with vendor_code_xfails("a signature over changed data", mechanism="CKM_ML_DSA"):
                    result = verify_single(rs.raw, rs.sh, pub, CKM_ML_DSA, tampered, sig)
                require_rejected(
                    result,
                    what="a signature over changed data",
                    mechanism="CKM_ML_DSA",
                )
            except CkrAssertionError as exc:
                # A tampered signature must be rejected; a clean non-spec reject
                # code (e.g. CKR_DEVICE_ERROR instead of CKR_SIGNATURE_INVALID) is
                # a noted deviation -> xfail, while a wrong-output assertion (the
                # tampered signature verified) propagates as a real failure.
                xfail_if_known_ckr(
                    exc, _PQC_SIGN_REJECT_RVS, "tampered signature rejected with non-spec CKR"
                )
                raise
        finally:
            destroy_quietly(rs.raw, rs.sh, pub)
            destroy_quietly(rs.raw, rs.sh, priv)

    def test_two_signatures_differ(self, p11_raw_session: Any) -> None:
        """Two signatures of the same message without a parameter, both of them right.

        The default is CKH_HEDGE_PREFERRED: "the token may create either a hedged signature or a
        deterministic signature" (PKCS#11 v3.2, 6.67.5). So equal ones only get a note.
        """
        rs = p11_raw_session
        _skip_if_no(rs, "ML_DSA")
        pub, priv = _generate_ml_dsa_keypair(rs)
        try:
            made = []
            for _ in range(2):
                made.append(_sign_or_xfail(rs, priv, CKM_ML_DSA))
                result = verify_single(rs.raw, rs.sh, pub, CKM_ML_DSA, _PLAINTEXT, made[-1])
                require_verified(result, mechanism=CKM_ML_DSA)
            if made[0] == made[1]:
                note(
                    "CKM_ML_DSA without a parameter makes deterministic signatures. PKCS#11 allows "
                    "it, and FIPS 204 recommends hedged ones.",
                    ComplianceLevel.NOT_RECOMMENDED,
                    reference="PKCS#11 v3.2, 6.67.5; FIPS 204",
                )
        finally:
            destroy_quietly(rs.raw, rs.sh, pub)
            destroy_quietly(rs.raw, rs.sh, priv)


#: Refusals of a variant that do not name the parameter as the reason.
_VARIANT_REFUSED_RVS = (
    CKR_ARGUMENTS_BAD,
    CKR_DEVICE_ERROR,
    CKR_FUNCTION_FAILED,
    CKR_FUNCTION_NOT_SUPPORTED,
    CKR_GENERAL_ERROR,
    CKR_MECHANISM_INVALID,
)


def _check_the_variant(rs: Any, keys: tuple[int, int], mechanism: int, hedge: int) -> None:
    """Sign twice: "must produce a hedged signature or fail", or a deterministic one.

    Both kinds verify in the same way, so only two signatures show which one the token made.
    """
    pub, priv = keys
    wants_equal = hedge == CKH_DETERMINISTIC_REQUIRED
    name = "CKH_DETERMINISTIC_REQUIRED" if wants_equal else "CKH_HEDGE_REQUIRED"
    mech_param = mech_sign_context(mechanism, hedge=hedge)
    made: list[bytes] = []
    try:
        for _ in range(2):
            made.append(
                sign_single(rs.raw, rs.sh, priv, mechanism, _PLAINTEXT, mech_param=mech_param)
            )
    except CkrAssertionError as exc:
        if not made and is_known_error(exc, (CKR_MECHANISM_PARAM_INVALID, CKR_ARGUMENTS_BAD)):
            pytest.skip(f"the token refuses {name}, as it may: {ckr_name(exc.rv)}")
        if not made:  # it may, but this code does not say so
            xfail_if_known_ckr(exc, _VARIANT_REFUSED_RVS, f"{ckm_name(mechanism)} with {name}")
        raise
    for signature in made:
        result = verify_single(
            rs.raw, rs.sh, pub, mechanism, _PLAINTEXT, signature, mech_param=mech_param
        )
        require_verified(result, mechanism=mechanism)
    equal = made[0] == made[1]
    if equal is wants_equal:
        return
    fail_as(
        "self_contradiction",
        kind="metadata",
        label=f"{ckm_name(mechanism)}:{name}",
        operation="C_Sign",
        mechanism=ckm_name(mechanism),
        summary=(
            f"C_Sign accepted {name}, but two signatures of the same data are "
            f"{'equal' if equal else 'different'}; the token must make such a signature or refuse"
        ),
    )


class TestMLDSAHedgeVariants:
    """ML-DSA signing with explicit hedge variants via CK_SIGN_ADDITIONAL_CONTEXT."""

    def test_hedge_preferred(self, p11_raw_session: Any) -> None:
        """CKH_HEDGE_PREFERRED -- default randomized signing."""
        rs = p11_raw_session
        _skip_if_no(rs, "ML_DSA")
        pub, priv = _generate_ml_dsa_keypair(rs)
        try:
            mech_param = mech_sign_context(CKM_ML_DSA, hedge=CKH_HEDGE_PREFERRED)
            sig = sign_single(rs.raw, rs.sh, priv, CKM_ML_DSA, _PLAINTEXT, mech_param=mech_param)
            assert len(sig) > 0
            result = verify_single(
                rs.raw,
                rs.sh,
                pub,
                CKM_ML_DSA,
                _PLAINTEXT,
                sig,
                mech_param=mech_param,
            )
            require_verified(result, mechanism=CKM_ML_DSA)
        finally:
            destroy_quietly(rs.raw, rs.sh, pub)
            destroy_quietly(rs.raw, rs.sh, priv)

    def test_hedge_required(self, p11_raw_session: Any) -> None:
        """CKH_HEDGE_REQUIRED -- each signature is another one."""
        rs = p11_raw_session
        _skip_if_no(rs, "ML_DSA")
        pub, priv = _generate_ml_dsa_keypair(rs)
        try:
            _check_the_variant(rs, (pub, priv), CKM_ML_DSA, CKH_HEDGE_REQUIRED)
        finally:
            destroy_quietly(rs.raw, rs.sh, pub)
            destroy_quietly(rs.raw, rs.sh, priv)

    def test_deterministic_required(self, p11_raw_session: Any) -> None:
        """CKH_DETERMINISTIC_REQUIRED -- signing must be deterministic."""
        rs = p11_raw_session
        _skip_if_no(rs, "ML_DSA")
        pub, priv = _generate_ml_dsa_keypair(rs)
        try:
            _check_the_variant(rs, (pub, priv), CKM_ML_DSA, CKH_DETERMINISTIC_REQUIRED)
        finally:
            destroy_quietly(rs.raw, rs.sh, pub)
            destroy_quietly(rs.raw, rs.sh, priv)


class TestSLHDSAHedgeVariants:
    """The same for SLH-DSA (PKCS#11 v3.2, 6.69.5), with a parameter set that signs fast."""

    def test_hedge_required(self, p11_raw_session: Any) -> None:
        """CKH_HEDGE_REQUIRED -- each signature is another one."""
        rs = p11_raw_session
        _skip_if_no(rs, "SLH_DSA")
        pub, priv = _generate_slh_dsa_keypair(rs, CKP_SLH_DSA_SHA2_128F)
        try:
            _check_the_variant(rs, (pub, priv), CKM_SLH_DSA, CKH_HEDGE_REQUIRED)
        finally:
            destroy_quietly(rs.raw, rs.sh, pub)
            destroy_quietly(rs.raw, rs.sh, priv)

    def test_deterministic_required(self, p11_raw_session: Any) -> None:
        """CKH_DETERMINISTIC_REQUIRED -- signing must be deterministic."""
        rs = p11_raw_session
        _skip_if_no(rs, "SLH_DSA")
        pub, priv = _generate_slh_dsa_keypair(rs, CKP_SLH_DSA_SHA2_128F)
        try:
            _check_the_variant(rs, (pub, priv), CKM_SLH_DSA, CKH_DETERMINISTIC_REQUIRED)
        finally:
            destroy_quietly(rs.raw, rs.sh, pub)
            destroy_quietly(rs.raw, rs.sh, priv)


class TestSLHDSAKeyGeneration:
    """SLH-DSA key generation tests."""

    def test_slh_dsa_keypair_gen(self, p11_raw_session: Any) -> None:
        """Generate an SLH-DSA key pair."""
        rs = p11_raw_session
        _skip_if_no(rs, "SLH_DSA")
        try:
            pub, priv = _generate_slh_dsa_keypair(rs)
        except CkrAssertionError as exc:
            xfail_if_known_ckr(
                exc,
                _PQC_KEYGEN_REJECT_RVS,
                "Advertised CKM_SLH_DSA key generation is not operational",
            )
            raise
        try:
            assert pub != 0
            assert priv != 0
        finally:
            destroy_quietly(rs.raw, rs.sh, pub)
            destroy_quietly(rs.raw, rs.sh, priv)

    def test_slh_dsa_keypair_key_type(self, p11_raw_session: Any) -> None:
        """SLH-DSA keys report correct key type."""
        rs = p11_raw_session
        _skip_if_no(rs, "SLH_DSA")
        try:
            pub, priv = _generate_slh_dsa_keypair(rs)
        except CkrAssertionError as exc:
            xfail_if_known_ckr(
                exc,
                _PQC_KEYGEN_REJECT_RVS,
                "Advertised CKM_SLH_DSA key generation is not operational",
            )
            raise
        try:
            pub_kt = attr_or_record(
                read_attributes(rs.raw, rs.sh, pub, [CKA_KEY_TYPE]),
                CKA_KEY_TYPE,
                label="SLH_DSA:public CKA_KEY_TYPE readback",
                reason="not_operational",
                inherit_mechanism=False,
            )
            priv_kt = attr_or_record(
                read_attributes(rs.raw, rs.sh, priv, [CKA_KEY_TYPE]),
                CKA_KEY_TYPE,
                label="SLH_DSA:private CKA_KEY_TYPE readback",
                reason="not_operational",
                inherit_mechanism=False,
            )
            if pub_kt is not MISSING_ATTRIBUTE:
                assert_correct(
                    actual=pub_kt,
                    expected=CKK_SLH_DSA,
                    label="SLH_DSA:public CKA_KEY_TYPE readback",
                    operation="C_GetAttributeValue",
                    inherit_mechanism=False,
                    kind="metadata",
                )
            if priv_kt is not MISSING_ATTRIBUTE:
                assert_correct(
                    actual=priv_kt,
                    expected=CKK_SLH_DSA,
                    label="SLH_DSA:private CKA_KEY_TYPE readback",
                    operation="C_GetAttributeValue",
                    inherit_mechanism=False,
                    kind="metadata",
                )
        finally:
            destroy_quietly(rs.raw, rs.sh, pub)
            destroy_quietly(rs.raw, rs.sh, priv)

    @pytest.mark.parametrize(
        "param_set",
        [CKP_SLH_DSA_SHA2_128S, CKP_SLH_DSA_SHA2_128F, CKP_SLH_DSA_SHA2_256F],
        ids=["SHA2_128S", "SHA2_128F", "SHA2_256F"],
    )
    def test_slh_dsa_keypair_parameter_set(self, p11_raw_session: Any, param_set: int) -> None:
        """A key with an explicit parameter set has this set, and its signatures their length.

        `KeyStrength` compares both, here and in every test that makes such a key.
        """
        rs = p11_raw_session
        _skip_if_no(rs, "SLH_DSA")
        try:
            pub, priv = _generate_slh_dsa_keypair(rs, param_set=param_set)
        except CkrAssertionError as exc:
            if not is_known_error(exc, _PQC_KEYGEN_REJECT_RVS):
                raise
            skip_refused(
                exc.rv,
                f"Module does not support CKA_PARAMETER_SET={param_set}",
                label=f"SLH_DSA key pair with CKA_PARAMETER_SET={param_set}",
                operation="C_GenerateKeyPair",
                mechanism="CKM_SLH_DSA_KEY_PAIR_GEN",
            )
        try:
            assert pub != 0 and priv != 0
            _sign_or_xfail(rs, priv, CKM_SLH_DSA)
        finally:
            destroy_quietly(rs.raw, rs.sh, pub)
            destroy_quietly(rs.raw, rs.sh, priv)


class TestSLHDSASignVerify:
    """SLH-DSA sign/verify round-trip tests."""

    def test_sign_and_verify(self, p11_raw_session: Any) -> None:
        """SLH-DSA sign + verify round-trip."""
        rs = p11_raw_session
        _skip_if_no(rs, "SLH_DSA")
        try:
            pub, priv = _generate_slh_dsa_keypair(rs)
        except CkrAssertionError as exc:
            xfail_if_known_ckr(
                exc,
                _PQC_KEYGEN_REJECT_RVS,
                "Advertised CKM_SLH_DSA key generation is not operational",
            )
            raise
        try:
            sig = sign_single(rs.raw, rs.sh, priv, CKM_SLH_DSA, _PLAINTEXT)
        except CkrAssertionError as exc:
            xfail_if_known_ckr(
                exc,
                _PQC_SIGN_REJECT_RVS,
                "Advertised CKM_SLH_DSA sign operation is not operational",
            )
            raise
        try:
            assert isinstance(sig, bytes) and len(sig) > 0
            result = verify_single(rs.raw, rs.sh, pub, CKM_SLH_DSA, _PLAINTEXT, sig)
            require_verified(result, mechanism=CKM_SLH_DSA)
        finally:
            destroy_quietly(rs.raw, rs.sh, pub)
            destroy_quietly(rs.raw, rs.sh, priv)

    def test_tampered_message_fails_verification(self, p11_raw_session: Any) -> None:
        """Tampered message fails SLH-DSA verification."""
        rs = p11_raw_session
        _skip_if_no(rs, "SLH_DSA")
        try:
            pub, priv = _generate_slh_dsa_keypair(rs)
        except CkrAssertionError as exc:
            xfail_if_known_ckr(
                exc,
                _PQC_KEYGEN_REJECT_RVS,
                "Advertised CKM_SLH_DSA key generation is not operational",
            )
            raise
        try:
            sig = sign_single(rs.raw, rs.sh, priv, CKM_SLH_DSA, _PLAINTEXT)
        except CkrAssertionError as exc:
            xfail_if_known_ckr(
                exc,
                _PQC_SIGN_REJECT_RVS,
                "Advertised CKM_SLH_DSA sign operation is not operational",
            )
            raise
        try:
            tampered = _PLAINTEXT[:-1] + bytes([_PLAINTEXT[-1] ^ 0xFF])
            try:
                with vendor_code_xfails("a signature over changed data", mechanism="CKM_SLH_DSA"):
                    result = verify_single(rs.raw, rs.sh, pub, CKM_SLH_DSA, tampered, sig)
                require_rejected(
                    result,
                    what="a signature over changed data",
                    mechanism="CKM_SLH_DSA",
                )
            except CkrAssertionError as exc:
                # A tampered signature must be rejected; a clean non-spec reject
                # code (e.g. CKR_DEVICE_ERROR instead of CKR_SIGNATURE_INVALID) is
                # a noted deviation -> xfail, while a wrong-output assertion (the
                # tampered signature verified) propagates as a real failure.
                xfail_if_known_ckr(
                    exc, _PQC_SIGN_REJECT_RVS, "tampered signature rejected with non-spec CKR"
                )
                raise
        finally:
            destroy_quietly(rs.raw, rs.sh, pub)
            destroy_quietly(rs.raw, rs.sh, priv)
