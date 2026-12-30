"""NIST ACVP ML-DSA test vectors (FIPS 204).

Tests ML-DSA-44, ML-DSA-65, and ML-DSA-87 parameter sets:
- Key generation (ML-DSA-keyGen-FIPS204)
- Signature generation (ML-DSA-sigGen-FIPS204)
- Signature verification (ML-DSA-sigVer-FIPS204)

Supports pure ML-DSA, the Hash-ML-DSA variants, and the rows that give only the
message representative mu, which go to CKM_ML_DSA_EXTERNAL_MU.

Requires: pkcs11-check fetch-data acvp

Skips gracefully if ACVP vectors not cloned or mechanism unavailable.
"""

from __future__ import annotations

from typing import Any, NoReturn

import pytest

from pkcs11_check.classification import fail_as, set_mechanism, set_params, xfail_as
from pkcs11_check.raw.pack import attr_ulong
from pkcs11_check.raw.pack_mechanisms import mech_sign_context
from pkcs11_check.raw.recipes import (
    destroy_quietly,
    import_pqc_private_key,
    import_pqc_public_key,
    sign_single,
    verify_single,
)
from pkcs11_check.raw.types_std import (
    CKA_PARAMETER_SET,
    CKA_SIGN,
    CKA_VERIFY,
    CKF_SIGN,
    CKF_VERIFY,
    CKK_ML_DSA,
    CKM_ML_DSA_KEY_PAIR_GEN,
    CKP_ML_DSA_44,
    CKP_ML_DSA_65,
    CKP_ML_DSA_87,
    CKR_ATTRIBUTE_READ_ONLY,
    CKR_ATTRIBUTE_VALUE_INVALID,
    CKR_DEVICE_ERROR,
    CKR_FUNCTION_FAILED,
    CKR_FUNCTION_NOT_SUPPORTED,
    CKR_GENERAL_ERROR,
    CKR_KEY_SIZE_RANGE,
    CKR_MECHANISM_INVALID,
    CKR_MECHANISM_PARAM_INVALID,
    CKR_TEMPLATE_INCONSISTENT,
)
from pkcs11_check.testcases._key_forms import gen_keypair
from pkcs11_check.testcases._local_verify import (
    fail_own_ml_dsa_verify,
    ml_dsa_public_key_length,
    read_value_if_given,
    require_ml_dsa_signature,
)
from pkcs11_check.testcases._signature_policy import (
    judge_refused_genuine,
    signature_rejected_or_xfail,
)
from pkcs11_check.testcases.acvp._duplicates import skip_duplicate_pkcs11_input
from pkcs11_check.testcases.acvp._mldsa_helpers import (
    EXTERNAL_MU,
    MldsaMechanism,
    get_mldsa_mechanism,
    load_mldsa_keygen_vectors,
    load_mldsa_siggen_vectors,
    load_mldsa_sigver_vectors,
    mldsa_prehash_mu,
    resolve_mldsa_mechanism,
)
from pkcs11_check.testcases.acvp.acvp_loader import ACVP_AVAILABLE
from pkcs11_check.testcases.conftest import (
    is_known_error,
    skip_unless_mechanism_flag,
    xfail_if_known_ckr,
)

pytestmark = [pytest.mark.kat, pytest.mark.acvp, pytest.mark.pqc, pytest.mark.key_is_a_means]

if not ACVP_AVAILABLE:
    pytest.skip(
        "ACVP vectors not cloned (run: pkcs11-check fetch-data acvp)",
        allow_module_level=True,
    )

# Parameter set display names
_PARAM_SET_NAMES: dict[int, str] = {
    int(CKP_ML_DSA_44): "ML-DSA-44",
    int(CKP_ML_DSA_65): "ML-DSA-65",
    int(CKP_ML_DSA_87): "ML-DSA-87",
}

_UNSUPPORTED_RVS = (
    CKR_MECHANISM_INVALID,
    CKR_ATTRIBUTE_VALUE_INVALID,
    CKR_ATTRIBUTE_READ_ONLY,
    CKR_TEMPLATE_INCONSISTENT,
    CKR_KEY_SIZE_RANGE,
    CKR_MECHANISM_PARAM_INVALID,
)


_MLDSA_RUNTIME_REJECT_RVS = (
    CKR_DEVICE_ERROR,
    CKR_FUNCTION_FAILED,
    CKR_FUNCTION_NOT_SUPPORTED,
    CKR_GENERAL_ERROR,
    CKR_MECHANISM_INVALID,
    CKR_MECHANISM_PARAM_INVALID,
)


def _resolve_vec_mechanism(vec: dict[str, Any]) -> MldsaMechanism:
    """Resolve one SigGen/SigVer vector to its single mechanism identity.

    Called exactly once per vector; the result feeds the capability gate,
    the mechanism-flag check, set_mechanism evidence, and invocation.
    """
    if vec.get("is_mu"):
        return EXTERNAL_MU
    pre_hash = vec["pre_hash"]
    if pre_hash == "preHash":
        pre_hash = vec.get("hash_alg", "pure")
    return resolve_mldsa_mechanism(pre_hash)


def _interface_params(vec: dict[str, Any]) -> dict[str, str]:
    """The FIPS 204 interface that the call uses, and that of the vector where it differs.

    CKM_ML_DSA only takes an ordinary message. So a message that the data has for the internal
    interface is signed as an ordinary one, and is no test of the internal interface.
    """
    made_for = vec.get("signature_interface")
    if not made_for:
        return {}
    used = "internal" if vec.get("is_mu") else "external"
    return {"sig_interface": used, **({} if used == made_for else {"vector_interface": made_for})}


def _handle_unsupported(exc: AssertionError, param_set: str) -> None:
    """Check if exception indicates unsupported parameter set and skip if so."""
    if is_known_error(exc, _UNSUPPORTED_RVS):
        pytest.skip(f"ML-DSA parameter set {param_set} not supported: {exc}")
    raise


def _xfail_if_mldsa_runtime_reject(exc: AssertionError, label: str) -> NoReturn:
    """Classify advertised ML-DSA operation rejects as non-clean findings."""
    xfail_if_known_ckr(
        exc,
        _MLDSA_RUNTIME_REJECT_RVS,
        f"{label}: advertised ML-DSA operation is not operational",
    )
    raise exc


_KEYGEN_VECTORS = load_mldsa_keygen_vectors()
_SIGGEN_VECTORS = load_mldsa_siggen_vectors()
_SIGVER_VECTORS = load_mldsa_sigver_vectors()


class TestMlDsaKeyGen:
    """ML-DSA key generation tests using ACVP vectors."""

    @pytest.mark.parametrize("vec_id,vec", _KEYGEN_VECTORS, ids=[v[0] for v in _KEYGEN_VECTORS])
    def test_mldsa_keygen(self, p11_module_session: Any, vec_id: str, vec: dict[str, Any]) -> None:
        """Test ML-DSA keypair generation and roundtrip sign/verify."""
        rs = p11_module_session
        if not rs.has_mechanism("ML_DSA_KEY_PAIR_GEN"):
            pytest.skip("ML_DSA_KEY_PAIR_GEN not supported by module")

        param_set_name = vec["param_set"]
        set_params({"mldsa": str(vec.get("param_set", "")).removeprefix("ML-DSA-")})
        skip_duplicate_pkcs11_input(vec, "ML-DSA KeyGen")
        # Roundtrip below signs with pure ML-DSA then verifies: declare C_Sign
        # only, one call -- C_Verify is backstopped by TestMlDsaSigVer.
        set_mechanism("ML_DSA", operation="C_Sign", expect_success=True)

        pub_key = priv_key = 0
        try:
            # Generate keypair with specific parameter set
            pub_key, priv_key = gen_keypair(
                rs.raw,
                rs.sh,
                mechanism=CKM_ML_DSA_KEY_PAIR_GEN,
                pub_base=[attr_ulong(CKA_PARAMETER_SET, vec["parameter_set"])],
                priv_base=[],
                public_attrs={CKA_VERIFY: True},
                private_attrs={CKA_SIGN: True},
                pub_skip={CKA_PARAMETER_SET},
            )
            assert pub_key != 0, f"{vec_id}: Public key handle is zero"
            assert priv_key != 0, f"{vec_id}: Private key handle is zero"

            # Test roundtrip sign/verify using pure ML-DSA mechanism
            test_msg = b"ML-DSA keygen test message"
            mech = get_mldsa_mechanism("pure")  # Pure ML-DSA
            try:
                sig = sign_single(rs.raw, rs.sh, priv_key, mech, test_msg)
            except AssertionError as exc:
                _xfail_if_mldsa_runtime_reject(exc, f"{vec_id}: keygen roundtrip sign")
            public_key = read_value_if_given(rs, pub_key, label=vec_id)
            host_verified = require_ml_dsa_signature(
                vec["parameter_set"],
                public_key,
                test_msg,
                sig,
                label=f"{vec_id}:keygen roundtrip",
                mechanism="CKM_ML_DSA",
                key_from="CKA_VALUE",
            )
            try:
                verified = verify_single(rs.raw, rs.sh, pub_key, mech, test_msg, sig)
            except AssertionError as exc:
                _xfail_if_mldsa_runtime_reject(exc, f"{vec_id}: keygen roundtrip verify")
            if not verified:
                fail_own_ml_dsa_verify(
                    label=f"{vec_id}:keygen roundtrip",
                    mechanism="CKM_ML_DSA",
                    host_verified=host_verified,
                )
            key_length = ml_dsa_public_key_length(vec["parameter_set"])
            if public_key is not None and len(public_key) != key_length:
                xfail_as(
                    "not_operational",
                    kind="metadata",
                    label=f"{vec_id}:CKA_VALUE",
                    operation="C_GetAttributeValue",
                    inherit_mechanism=False,
                    summary=(
                        f"{vec_id}: CKA_VALUE of the generated public key has "
                        f"{len(public_key)} bytes, and not {key_length}"
                    ),
                )
        except AssertionError as exc:
            _handle_unsupported(exc, param_set_name)
        finally:
            destroy_quietly(rs.raw, rs.sh, pub_key)
            destroy_quietly(rs.raw, rs.sh, priv_key)


class TestMlDsaSigGen:
    """ML-DSA signature generation tests using ACVP vectors."""

    @pytest.mark.parametrize("vec_id,vec", _SIGGEN_VECTORS, ids=[v[0] for v in _SIGGEN_VECTORS])
    def test_mldsa_siggen(self, p11_module_session: Any, vec_id: str, vec: dict[str, Any]) -> None:
        """Test ML-DSA signature generation from NIST ACVP SigGen vectors."""
        rs = p11_module_session
        resolved = _resolve_vec_mechanism(vec)
        mech_name = resolved.name
        if not rs.has_mechanism(mech_name):
            pytest.skip(f"{mech_name} mechanism not supported by module")
        skip_unless_mechanism_flag(rs, mech_name, int(CKF_SIGN))
        siggen_params = {"mldsa": str(vec.get("param_set", "")).removeprefix("ML-DSA-")}
        siggen_params |= _interface_params(vec)
        if vec.get("deterministic") is not None:
            siggen_params["deterministic"] = str(bool(vec["deterministic"])).lower()
        set_params(siggen_params)
        set_mechanism(mech_name, operation="C_Sign", expect_success=True)

        priv_key = 0
        try:
            # Import the private key from the vector
            if "sk" not in vec:
                pytest.skip(f"No private key available for {vec_id}")

            priv_key = import_pqc_private_key(
                rs.raw,
                rs.sh,
                key_type=int(CKK_ML_DSA),
                value=vec["sk"],
                parameter_set=vec["parameter_set"],
                attrs={CKA_SIGN: True},
            )

            # Sign with the same resolved mechanism the gate admitted.
            mech = resolved.value

            # Sign the message, passing context via CK_SIGN_ADDITIONAL_CONTEXT
            # when non-empty (pure ML-DSA only -- hash variants use mech_hash_sign_context)
            context = vec.get("context", b"")
            if isinstance(context, str):
                context = bytes.fromhex(context) if context else b""
            mech_param = mech_sign_context(mech, context=context) if context else None
            try:
                sig = sign_single(rs.raw, rs.sh, priv_key, mech, vec["msg"], mech_param=mech_param)
            except AssertionError as exc:
                _xfail_if_mldsa_runtime_reject(exc, f"{vec_id}: signature generation")

            # Note: ML-DSA is probabilistic, so we can't compare signatures
            # Instead, verify the signature we just generated (if pk available)
            pk_bytes = vec.get("pk", b"")
            judged: dict[str, Any] = {
                "label": f"{vec_id}:ML-DSA:sign-verify",
                "mechanism": f"CKM_{mech_name}",
                "source": vec.get("_source"),
                "vector_id": vec.get("_vector_id"),
            }
            signed, is_mu = vec["msg"], bool(vec.get("is_mu"))
            if vec["pre_hash"] == "preHash" and pk_bytes:
                signed = mldsa_prehash_mu(pk_bytes, signed, vec["hash_alg"], context)
                is_mu = True
            host_verified = require_ml_dsa_signature(
                vec["parameter_set"],
                pk_bytes or None,
                signed,
                sig,
                context=context,
                is_mu=is_mu,
                **judged,
            )
            if not pk_bytes or not rs.has_mechanism_flag(mech_name, int(CKF_VERIFY)):
                return

            pub_key = import_pqc_public_key(
                rs.raw,
                rs.sh,
                key_type=int(CKK_ML_DSA),
                value=pk_bytes,
                parameter_set=vec["parameter_set"],
                attrs={CKA_VERIFY: True},
            )

            try:
                try:
                    verified = verify_single(
                        rs.raw,
                        rs.sh,
                        pub_key,
                        mech,
                        vec["msg"],
                        sig,
                        mech_param=mech_param,
                    )
                except AssertionError as exc:
                    _xfail_if_mldsa_runtime_reject(
                        exc, f"{vec_id}: generated signature verification"
                    )
                if not verified:
                    fail_own_ml_dsa_verify(host_verified=host_verified, **judged)
            finally:
                destroy_quietly(rs.raw, rs.sh, pub_key)

        except AssertionError as exc:
            _handle_unsupported(exc, vec["param_set"])
        finally:
            if priv_key:
                destroy_quietly(rs.raw, rs.sh, priv_key)


class TestMlDsaSigVer:
    """ML-DSA signature verification tests using ACVP vectors."""

    @pytest.mark.parametrize("vec_id,vec", _SIGVER_VECTORS, ids=[v[0] for v in _SIGVER_VECTORS])
    def test_acvp_mldsa_sigver(
        self, p11_module_session: Any, vec_id: str, vec: dict[str, Any]
    ) -> None:
        """ML-DSA signature verification from NIST ACVP SigVer vectors."""
        rs = p11_module_session
        resolved = _resolve_vec_mechanism(vec)
        mech_name = resolved.name

        # Check if the mechanism is supported
        # Pure ML-DSA uses CKM_ML_DSA, Hash-ML-DSA uses hash-specific mechanisms
        if not rs.has_mechanism(mech_name):
            pytest.skip(f"{mech_name} mechanism not supported by module")
        skip_unless_mechanism_flag(rs, mech_name, int(CKF_VERIFY))
        set_params({"mldsa": str(vec.get("param_set", "")).removeprefix("ML-DSA-")})
        set_mechanism(mech_name, operation="C_Verify", expect_success=bool(vec["expected_pass"]))

        pub_key = 0
        try:
            # Import the public key from the vector
            pub_key = import_pqc_public_key(
                rs.raw,
                rs.sh,
                key_type=int(CKK_ML_DSA),
                value=vec["pk"],
                parameter_set=vec["parameter_set"],
                attrs={CKA_VERIFY: True},
            )

            # Verify with the same resolved mechanism the gate admitted.
            mech = resolved.value

            # Verify the signature, passing context when non-empty
            context = vec.get("context", b"")
            if isinstance(context, str):
                context = bytes.fromhex(context) if context else b""
            mech_param = mech_sign_context(mech, context=context) if context else None
            try:
                verified = verify_single(
                    rs.raw,
                    rs.sh,
                    pub_key,
                    mech,
                    vec["msg"],
                    vec["sig"],
                    mech_param=mech_param,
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
                        label=f"{mech_name}:verify",
                        summary=f"{vec_id}: advertised Hash-ML-DSA params are not operational",
                        source=vec.get("_source"),
                        vector_id=vec.get("_vector_id"),
                    )
                verified = signature_rejected_or_xfail(exc, vec_id)

            if not vec["expected_pass"] and verified:
                fail_as(
                    "accepted_invalid",
                    kind="crypto",
                    label=f"{mech_name}:verify",
                    summary=f"{vec_id}: module ACCEPTED an INVALID ML-DSA signature",
                    source=vec.get("_source"),
                    vector_id=vec.get("_vector_id"),
                )
            if vec["expected_pass"] and not verified:
                fail_as(
                    "wrong_result",
                    kind="crypto",
                    label=f"{mech_name}:verify",
                    summary=f"{vec_id}: module rejected a VALID ML-DSA signature",
                    source=vec.get("_source"),
                    vector_id=vec.get("_vector_id"),
                )
        except AssertionError as exc:
            _handle_unsupported(exc, vec["param_set"])
        finally:
            if pub_key:
                destroy_quietly(rs.raw, rs.sh, pub_key)
