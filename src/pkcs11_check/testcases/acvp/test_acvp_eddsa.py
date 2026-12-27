"""NIST ACVP EdDSA test vectors (FIPS 186-5 / RFC 8032).

Tests Ed25519 and Ed448:
- Key generation (EDDSA-KeyGen-1.0)
- Key verification (EDDSA-KeyVer-1.0)
- Signature verification (EDDSA-SigVer-1.0)
- Signature generation (EDDSA-SigGen-1.0)

Requires: pkcs11-check fetch-data acvp

Skips gracefully if ACVP vectors not cloned or mechanism unavailable.
"""

from __future__ import annotations

from typing import Any

import pytest

from pkcs11_check.classification import classify, fail_as, set_mechanism, set_params, xfail_as
from pkcs11_check.compliance import ComplianceLevel, note
from pkcs11_check.raw.pack import attr_bytes
from pkcs11_check.raw.recipes import (
    destroy_quietly,
    gen_keypair,
    sign_single,
    verify_single,
)
from pkcs11_check.raw.rv import CkrAssertionError, ckr_name, refusal_name
from pkcs11_check.raw.types_std import (
    CKA_EC_PARAMS,
    CKA_SIGN,
    CKA_VERIFY,
    CKF_VERIFY,
    CKK_EC_EDWARDS,
    CKM_EC_EDWARDS_KEY_PAIR_GEN,
    CKM_EDDSA,
    CKR_ATTRIBUTE_VALUE_INVALID,
    CKR_CURVE_NOT_SUPPORTED,
    CKR_DOMAIN_PARAMS_INVALID,
    CKR_FUNCTION_FAILED,
    CKR_KEY_HANDLE_INVALID,
    CKR_KEY_SIZE_RANGE,
    CKR_KEY_TYPE_INCONSISTENT,
    CKR_MECHANISM_INVALID,
    CKR_MECHANISM_PARAM_INVALID,
    CKR_PUBLIC_KEY_INVALID,
    CKR_TEMPLATE_INCONSISTENT,
)
from pkcs11_check.testcases._copy_mutability import classify_rv_validity_or_none
from pkcs11_check.testcases._eddsa_public_key import (
    import_eddsa_public_key_with_supported_encoding,
    select_eddsa_public_key_encoding,
    verify_eddsa_signature_with_supported_params,
)
from pkcs11_check.testcases._genuine_data import require_verified
from pkcs11_check.testcases._operability import not_operational_reason
from pkcs11_check.testcases._provisioning import provision_ec_private_key
from pkcs11_check.testcases._signature_policy import (
    NON_CLEAN_SIGNATURE_REJECT_RVS,
    SIGNATURE_REJECT_RVS,
    judge_refused_genuine,
    signature_rejected_or_xfail,
)
from pkcs11_check.testcases._unjudged_refusal import is_clean_refusal
from pkcs11_check.testcases.acvp._duplicates import skip_duplicate_pkcs11_input
from pkcs11_check.testcases.acvp._eddsa_helpers import (
    load_eddsa_keygen_vectors,
    load_eddsa_keyver_vectors,
    load_eddsa_siggen_vectors,
    load_eddsa_sigver_vectors,
)
from pkcs11_check.testcases.acvp.acvp_loader import ACVP_AVAILABLE
from pkcs11_check.testcases.conftest import (
    is_known_error,
    skip_unless_mechanism_flag,
    xfail_if_known_ckr,
)

pytestmark = [pytest.mark.kat, pytest.mark.acvp]

if not ACVP_AVAILABLE:
    pytest.skip(
        "ACVP vectors not cloned (run: pkcs11-check fetch-data acvp)",
        allow_module_level=True,
    )

_CURVE_UNSUPPORTED_RVS = (
    CKR_MECHANISM_INVALID,
    CKR_ATTRIBUTE_VALUE_INVALID,
    CKR_TEMPLATE_INCONSISTENT,
    CKR_CURVE_NOT_SUPPORTED,
    CKR_DOMAIN_PARAMS_INVALID,
    CKR_KEY_SIZE_RANGE,
)

# Split of the merged _CURVE_UNSUPPORTED_RVS for the public-key-import sites
# (import-skip audit A8): genuine capability absence (the curve is not supported)
# stays a skip; the broad import-reject codes are "advertised but not operational"
# on an advertised EDDSA path and become xfail.
_EDWARDS_CURVE_ABSENT_RVS = (
    CKR_CURVE_NOT_SUPPORTED,
    CKR_DOMAIN_PARAMS_INVALID,
)
_EDWARDS_PUBLIC_IMPORT_UNSUPPORTED_RVS = (
    CKR_MECHANISM_INVALID,
    CKR_ATTRIBUTE_VALUE_INVALID,
    CKR_TEMPLATE_INCONSISTENT,
    CKR_KEY_SIZE_RANGE,
)

_UNUSABLE_KEY_RVS = (
    CKR_KEY_HANDLE_INVALID,
    CKR_KEY_TYPE_INCONSISTENT,
    CKR_KEY_SIZE_RANGE,
    CKR_ATTRIBUTE_VALUE_INVALID,
)

_KEYVER_IMPORT_REJECT_RVS = (
    *_CURVE_UNSUPPORTED_RVS,
    CKR_FUNCTION_FAILED,
    CKR_KEY_TYPE_INCONSISTENT,
)

_EDDSA_PARAM_XFAIL_MSG = (
    "Module rejects explicit EdDSA mechanism params on an advertised EdDSA path"
)

_EDDSA_RUNTIME_REJECT_RVS = (
    *NON_CLEAN_SIGNATURE_REJECT_RVS,
    *_UNUSABLE_KEY_RVS,
    CKR_MECHANISM_INVALID,
    CKR_MECHANISM_PARAM_INVALID,
)


def _handle_unsupported_curve(exc: AssertionError, curve: str) -> None:
    """Check if exception indicates unsupported curve and skip if so."""
    if is_known_error(exc, _CURVE_UNSUPPORTED_RVS):
        pytest.skip(f"Curve {curve} not supported: {exc}")
    raise


def _xfail_if_eddsa_runtime_reject(exc: AssertionError, label: str) -> None:
    xfail_if_known_ckr(
        exc,
        _EDDSA_RUNTIME_REJECT_RVS,
        f"{label}: advertised EdDSA operation rejected",
    )


_KEYGEN_VECTORS = load_eddsa_keygen_vectors()
_KEYVER_VECTORS = load_eddsa_keyver_vectors()
_SIGVER_VECTORS = load_eddsa_sigver_vectors()
_SIGGEN_VECTORS = load_eddsa_siggen_vectors()
_SIGVER_PROBES_BY_CURVE: dict[str, dict[str, Any]] = {}
for _probe_id, _probe_vec in _SIGVER_VECTORS:
    if _probe_vec.get("expected_pass") and "q" in _probe_vec:
        _SIGVER_PROBES_BY_CURVE.setdefault(_probe_vec["curve"], _probe_vec)


def _select_eddsa_public_key_encoding_for_vector(rs: Any, vec: dict[str, Any]) -> None:
    """Probe raw vs DER-wrapped Edwards public-key import for this module/curve."""
    public_key = vec.get("q")
    if not isinstance(public_key, bytes):
        return
    probe = vec if vec.get("expected_pass") and "msg" in vec and "sig" in vec else None
    if probe is None:
        probe = _SIGVER_PROBES_BY_CURVE.get(vec["curve"])
    if probe is None:
        return
    try:
        select_eddsa_public_key_encoding(
            rs.raw,
            rs.sh,
            ec_params=probe["ec_params"],
            public_key=probe["q"],
            message=probe["msg"],
            signature=probe["sig"],
        )
    except AssertionError as exc:
        if is_known_error(exc, _EDWARDS_CURVE_ABSENT_RVS):
            # Genuine capability absence: this Edwards curve is not supported. Skip stays.
            pytest.skip(f"Cannot import EdDSA public key for {vec['curve']}: {exc}")
        if isinstance(exc, CkrAssertionError) and is_known_error(
            exc, _EDWARDS_PUBLIC_IMPORT_UNSUPPORTED_RVS
        ):
            # EDDSA is advertised (has_mechanism gate passed in the caller) and the
            # multi-encoding negotiated import is exhausted -> "advertised but not
            # operational" -> xfail per the classification model (not skip).
            # May include curve-capability rejects expressed as generic CKRs --
            # recorded as xfail, not hidden.
            classify(
                "not_operational",
                kind="crypto",
                label="EDDSA:key-import",
                summary=not_operational_reason(
                    "EDDSA:key-import",
                    f"{vec['curve']}: {ckr_name(exc.rv)}",
                ),
                source=vec.get("_source"),
                vector_id=vec.get("_vector_id"),
            )
        _xfail_if_eddsa_runtime_reject(
            exc,
            f"{vec['curve']} EdDSA public-key encoding probe",
        )


class TestEdDsaKeyGen:
    """EdDSA key generation tests using ACVP vectors."""

    @pytest.mark.parametrize("vec_id,vec", _KEYGEN_VECTORS, ids=[v[0] for v in _KEYGEN_VECTORS])
    def test_eddsa_keygen(self, p11_module_session: Any, vec_id: str, vec: dict[str, Any]) -> None:
        """Test EdDSA keypair generation and roundtrip sign/verify."""
        rs = p11_module_session
        if not rs.has_mechanism("EC_EDWARDS_KEY_PAIR_GEN"):
            pytest.skip("EC_EDWARDS_KEY_PAIR_GEN not supported by module")
        skip_duplicate_pkcs11_input(vec, "EdDSA KeyGen")
        set_params({"curve": vec.get("curve", "")})
        # Roundtrip below signs then verifies with CKM_EDDSA: declare C_Sign
        # only, one call -- C_Verify is backstopped by test_acvp_eddsa_sigver.
        set_mechanism("EDDSA", operation="C_Sign", expect_success=True)

        pub_key = priv_key = 0
        try:
            try:
                pub_key, priv_key = gen_keypair(
                    rs.raw,
                    rs.sh,
                    mechanism=CKM_EC_EDWARDS_KEY_PAIR_GEN,
                    pub_base=[attr_bytes(CKA_EC_PARAMS, vec["ec_params"])],
                    priv_base=[],
                    public_attrs={CKA_VERIFY: True},
                    private_attrs={CKA_SIGN: True},
                    pub_skip={CKA_EC_PARAMS},
                )
            except AssertionError as exc:
                _handle_unsupported_curve(exc, vec["curve"])

            assert pub_key != 0, f"{vec_id}: Public key handle is zero"
            assert priv_key != 0, f"{vec_id}: Private key handle is zero"

            try:
                test_msg = b"EdDSA keygen test message"
                sig = sign_single(rs.raw, rs.sh, priv_key, CKM_EDDSA, test_msg)
                verified = verify_single(rs.raw, rs.sh, pub_key, CKM_EDDSA, test_msg, sig)
            except AssertionError as exc:
                _xfail_if_eddsa_runtime_reject(exc, vec_id)
            require_verified(verified, mechanism=CKM_EDDSA, label=vec_id)
        finally:
            destroy_quietly(rs.raw, rs.sh, pub_key)
            destroy_quietly(rs.raw, rs.sh, priv_key)


class TestEdDsaKeyVer:
    """EdDSA key verification tests using ACVP vectors."""

    @pytest.mark.parametrize("vec_id,vec", _KEYVER_VECTORS, ids=[v[0] for v in _KEYVER_VECTORS])
    def test_eddsa_keyver(
        self, p11_module_session: Any, p11_config: Any, vec_id: str, vec: dict[str, Any]
    ) -> None:
        """Test EdDSA public key verification."""
        rs = p11_module_session
        if not rs.has_mechanism("EDDSA"):
            pytest.skip("EDDSA mechanism not supported by module")
        skip_unless_mechanism_flag(rs, CKM_EDDSA, int(CKF_VERIFY))
        set_params({"curve": vec.get("curve", "")})

        pub_key = 0
        try:
            _select_eddsa_public_key_encoding_for_vector(rs, vec)
            try:
                pub_key = import_eddsa_public_key_with_supported_encoding(
                    rs.raw,
                    rs.sh,
                    ec_params=vec["ec_params"],
                    public_key=vec.get("q", vec["ec_point"]),
                    attrs={CKA_VERIFY: True},
                )
            except AssertionError as e:
                if not vec["expected_pass"]:
                    if is_known_error(e, (CKR_PUBLIC_KEY_INVALID, *_KEYVER_IMPORT_REJECT_RVS)):
                        return
                    if isinstance(e, CkrAssertionError) and is_clean_refusal(e):
                        # The key is invalid, so this is no refusal of a valid request.
                        label = f"{vec_id}: invalid EdDSA public key"
                        xfail_as(
                            "nonspec_reject",
                            kind="crypto",
                            label=label,
                            operation="C_CreateObject",
                            inherit_mechanism=False,
                            actual=e.rv,
                            summary=f"{label} refused with {refusal_name(e.rv)}, "
                            "so the reason is unproven",
                        )
                else:
                    xfail_if_known_ckr(
                        e,
                        _KEYVER_IMPORT_REJECT_RVS,
                        f"{vec_id}: valid EdDSA key import rejected by advertised EDDSA path",
                    )
                raise

            if not vec["expected_pass"]:
                note(
                    f"{vec_id}: module imported an ACVP-invalid EdDSA public key; PKCS#11 "
                    "does not expose ACVP KeyVer, so import acceptance alone is inconclusive",
                    ComplianceLevel.EXTENDED,
                    reference="NIST ACVP EDDSA-KeyVer; PKCS#11 C_CreateObject/C_Verify",
                )

            try:
                sig_len = 64 if "25519" in vec["curve"] else 114
                verified = verify_eddsa_signature_with_supported_params(
                    rs.raw,
                    rs.sh,
                    public_key_handle=pub_key,
                    ec_params=vec["ec_params"],
                    message=b"x" * 32,
                    signature=b"\x00" * sig_len,
                )
            except AssertionError as exc:
                if is_known_error(exc, SIGNATURE_REJECT_RVS):
                    return
                if not vec["expected_pass"] and is_known_error(exc, (CKR_PUBLIC_KEY_INVALID,)):
                    return  # some modules look at the key only when it is used
                if is_known_error(exc, NON_CLEAN_SIGNATURE_REJECT_RVS):
                    xfail_as(
                        "nonspec_reject",
                        label=f"{vec_id}:EDDSA:verify",
                        summary=f"{vec_id}: invalid signature rejected with non-clean CKR",
                        source=vec.get("_source"),
                        vector_id=vec.get("_vector_id"),
                    )
                if is_known_error(exc, _UNUSABLE_KEY_RVS):
                    if not vec["expected_pass"]:
                        return
                    xfail_as(
                        "not_operational",
                        kind="crypto",
                        label=f"{vec_id}:EDDSA:verify",
                        summary=f"{vec_id}: imported valid EdDSA key is unusable for C_Verify",
                        source=vec.get("_source"),
                        vector_id=vec.get("_vector_id"),
                    )
                if isinstance(exc, CkrAssertionError):
                    classify_rv_validity_or_none(
                        exc.rv,
                        label=f"{vec_id}:EDDSA:verify",
                        operation=exc.operation or "C_Verify",
                        kind="crypto",
                        mechanism="CKM_EDDSA",
                    )
                raise

            if verified:
                fail_as(
                    "accepted_invalid",
                    kind="crypto",
                    label=f"{vec_id}:EDDSA:verify",
                    summary=f"{vec_id}: module accepted an invalid EdDSA signature",
                    source=vec.get("_source"),
                    vector_id=vec.get("_vector_id"),
                )
        finally:
            if pub_key:
                destroy_quietly(rs.raw, rs.sh, pub_key)


@pytest.mark.parametrize("vec_id,vec", _SIGVER_VECTORS, ids=[v[0] for v in _SIGVER_VECTORS])
def test_acvp_eddsa_sigver(p11_module_session: Any, vec_id: str, vec: dict[str, Any]) -> None:
    """EdDSA signature verification from NIST ACVP SigVer vectors."""
    rs = p11_module_session
    if not rs.has_mechanism("EDDSA"):
        pytest.skip("EDDSA mechanism not supported by module")
    skip_unless_mechanism_flag(rs, CKM_EDDSA, int(CKF_VERIFY))
    set_params({"curve": vec.get("curve", "")})

    pub_key = 0
    try:
        _select_eddsa_public_key_encoding_for_vector(rs, vec)
        try:
            pub_key = import_eddsa_public_key_with_supported_encoding(
                rs.raw,
                rs.sh,
                ec_params=vec["ec_params"],
                public_key=vec.get("q", vec["ec_point"]),
                attrs={CKA_VERIFY: True},
            )
        except AssertionError as exc:
            if is_known_error(exc, _EDWARDS_CURVE_ABSENT_RVS):
                # Genuine capability absence: this Edwards curve is not supported. Skip stays.
                pytest.skip(f"Cannot import EdDSA public key for {vec['curve']}: {exc}")
            if isinstance(exc, CkrAssertionError) and is_known_error(
                exc, _EDWARDS_PUBLIC_IMPORT_UNSUPPORTED_RVS
            ):
                # EDDSA is advertised (has_mechanism gate passed above) and the
                # negotiated import is exhausted -> "advertised but not operational"
                # -> xfail per the classification model (not skip).
                # May include curve-capability rejects expressed as generic CKRs --
                # recorded as xfail, not hidden.
                xfail_as(
                    "not_operational",
                    kind="crypto",
                    label="EDDSA:key-import",
                    summary=not_operational_reason(
                        "EDDSA:key-import",
                        f"{vec['curve']}: {ckr_name(exc.rv)}",
                    ),
                    source=vec.get("_source"),
                    vector_id=vec.get("_vector_id"),
                )
            xfail_if_known_ckr(
                exc,
                _KEYVER_IMPORT_REJECT_RVS,
                f"{vec_id}: ACVP EdDSA public-key import rejected by advertised EDDSA path",
            )
            raise

        try:
            verified = verify_eddsa_signature_with_supported_params(
                rs.raw,
                rs.sh,
                public_key_handle=pub_key,
                ec_params=vec["ec_params"],
                message=vec["msg"],
                signature=vec["sig"],
            )
        except AssertionError as exc:
            if vec["expected_pass"]:
                judge_refused_genuine(
                    exc, vec_id, source=vec.get("_source"), vector_id=vec.get("_vector_id")
                )
            if is_known_error(exc, {CKR_MECHANISM_PARAM_INVALID}):
                xfail_as(
                    "not_operational",
                    kind="crypto",
                    label="EDDSA:verify",
                    summary=f"{vec_id}: {_EDDSA_PARAM_XFAIL_MSG} for {vec['curve']}",
                    source=vec.get("_source"),
                    vector_id=vec.get("_vector_id"),
                )
            verified = signature_rejected_or_xfail(exc, vec_id)

        if not vec["expected_pass"] and verified:
            fail_as(
                "accepted_invalid",
                kind="crypto",
                label="EDDSA:verify",
                summary=f"{vec_id}: module ACCEPTED an INVALID EdDSA signature",
                source=vec.get("_source"),
                vector_id=vec.get("_vector_id"),
            )
        if vec["expected_pass"] and not verified:
            fail_as(
                "wrong_result",
                kind="crypto",
                label="EDDSA:verify",
                summary=f"{vec_id}: module rejected a VALID EdDSA signature",
                source=vec.get("_source"),
                vector_id=vec.get("_vector_id"),
            )
    finally:
        if pub_key:
            destroy_quietly(rs.raw, rs.sh, pub_key)


@pytest.mark.parametrize("vec_id,vec", _SIGGEN_VECTORS, ids=[v[0] for v in _SIGGEN_VECTORS])
def test_acvp_eddsa_siggen(
    p11_module_session: Any, p11_config: Any, vec_id: str, vec: dict[str, Any]
) -> None:
    """Ed25519 signature generation from NIST ACVP SigGen vectors."""
    rs = p11_module_session
    if not rs.has_mechanism("EDDSA"):
        pytest.skip("EDDSA mechanism not supported by module")
    set_params({"curve": vec.get("curve", "")})
    set_mechanism("EDDSA", operation="C_Sign", expect_success=True)

    priv_key = 0
    try:
        try:
            priv_key = provision_ec_private_key(
                rs,
                p11_config,
                ec_params=vec["ec_params"],
                value=vec["d"],
                key_type=CKK_EC_EDWARDS,
                attrs={CKA_SIGN: True},
                label="acvp EdDSA siggen KAT",
            )
        except AssertionError as exc:
            if is_known_error(exc, _CURVE_UNSUPPORTED_RVS):
                pytest.skip(f"Cannot import Ed25519 private key for {vec_id}: {exc}")
            raise

        try:
            sig = sign_single(rs.raw, rs.sh, priv_key, CKM_EDDSA, vec["msg"])
        except AssertionError as exc:
            _xfail_if_eddsa_runtime_reject(exc, vec_id)

        if sig != vec["expected_sig"]:
            fail_as(
                "wrong_result",
                kind="crypto",
                label="EDDSA:sign",
                summary=f"{vec_id}: EdDSA signature mismatch",
                source=vec.get("_source"),
                vector_id=vec.get("_vector_id"),
            )
    finally:
        if priv_key:
            destroy_quietly(rs.raw, rs.sh, priv_key)
