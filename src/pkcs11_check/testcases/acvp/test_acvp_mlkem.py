"""NIST ACVP ML-KEM test vectors (FIPS 203).

Tests ML-KEM-512, ML-KEM-768, and ML-KEM-1024 parameter sets:
- Key generation (ML-KEM-keyGen-FIPS203)
- Encapsulation (ML-KEM-encapDecap-FIPS203 encapsulation)
- Decapsulation (ML-KEM-encapDecap-FIPS203 decapsulation)

Requires: pkcs11-check fetch-data acvp

Skips gracefully if ACVP vectors not cloned or mechanism unavailable.
"""

from __future__ import annotations

from typing import Any, NoReturn

import pytest

from pkcs11_check.classification import classify, fail_as, record_as
from pkcs11_check.compliance import ComplianceLevel, note
from pkcs11_check.raw.pack import attr_ulong
from pkcs11_check.raw.recipes import (
    decapsulate_key,
    destroy_quietly,
    encapsulate_key,
    import_pqc_private_key,
    import_pqc_public_key,
    read_attributes,
)
from pkcs11_check.raw.rv import CkrAssertionError, ckr_name
from pkcs11_check.raw.types_std import (
    CKA_CLASS,
    CKA_DECAPSULATE,
    CKA_ENCAPSULATE,
    CKA_EXTRACTABLE,
    CKA_KEY_TYPE,
    CKA_PARAMETER_SET,
    CKA_SENSITIVE,
    CKA_TOKEN,
    CKA_VALUE,
    CKA_VALUE_LEN,
    CKF_DECAPSULATE,
    CKF_ENCAPSULATE,
    CKK_AES,
    CKK_ML_KEM,
    CKM_ML_KEM_KEY_PAIR_GEN,
    CKO_SECRET_KEY,
    CKR_ATTRIBUTE_READ_ONLY,
    CKR_ATTRIBUTE_VALUE_INVALID,
    CKR_DEVICE_ERROR,
    CKR_FUNCTION_FAILED,
    CKR_FUNCTION_NOT_SUPPORTED,
    CKR_GENERAL_ERROR,
    CKR_HOST_MEMORY,
    CKR_KEY_FUNCTION_NOT_PERMITTED,
    CKR_KEY_SIZE_RANGE,
    CKR_KEY_TYPE_INCONSISTENT,
    CKR_MECHANISM_INVALID,
    CKR_MECHANISM_PARAM_INVALID,
    CKR_OK,
    CKR_PARAMETER_SET_NOT_SUPPORTED,
    CKR_TEMPLATE_INCONSISTENT,
)
from pkcs11_check.testcases._attribute_values import MISSING_ATTRIBUTE, attr_or_record
from pkcs11_check.testcases._capability_claims import _enclosing_test_qualname
from pkcs11_check.testcases._key_forms import gen_keypair
from pkcs11_check.testcases._local_verify import read_value_if_given
from pkcs11_check.testcases.acvp._duplicates import skip_duplicate_pkcs11_input
from pkcs11_check.testcases.acvp._mlkem_helpers import (
    get_mlkem_mechanism,
    load_mlkem_decap_vectors,
    load_mlkem_encap_vectors,
    load_mlkem_keygen_vectors,
    load_mlkem_rejection_vectors,
)
from pkcs11_check.testcases.acvp.acvp_loader import ACVP_AVAILABLE
from pkcs11_check.testcases.conftest import assert_correct, is_known_error, xfail_if_known_ckr

pytestmark = [pytest.mark.kat, pytest.mark.acvp, pytest.mark.pqc, pytest.mark.key_is_a_means]

if not ACVP_AVAILABLE:
    pytest.skip(
        "ACVP vectors not cloned (run: pkcs11-check fetch-data acvp)",
        allow_module_level=True,
    )

# Standard template for encapsulated/decapsulated secret key output.
# Some modules mandate CKA_CLASS and CKA_KEY_TYPE on KEM output keys.
_SECRET_KEY_ATTRS: dict[int, object] = {
    CKA_CLASS: CKO_SECRET_KEY,
    CKA_KEY_TYPE: CKK_AES,
    # PKCS#11 v3.2: CKM_ML_KEM contributes CKA_VALUE but the length attribute required by the
    # key type must be specified; strict-but-conformant modules reject its
    # absence with CKR_TEMPLATE_INCONSISTENT. The ML-KEM shared secret is 32 bytes (FIPS 203).
    CKA_VALUE_LEN: 32,
    CKA_SENSITIVE: False,
    CKA_EXTRACTABLE: True,
}

_MLKEM_CAPABILITY_REJECT_RVS = (
    CKR_ATTRIBUTE_READ_ONLY,
    CKR_ATTRIBUTE_VALUE_INVALID,
    CKR_KEY_SIZE_RANGE,
    CKR_MECHANISM_PARAM_INVALID,
    CKR_PARAMETER_SET_NOT_SUPPORTED,
    CKR_TEMPLATE_INCONSISTENT,
)
_MLKEM_RUNTIME_REJECT_RVS = (
    CKR_ATTRIBUTE_VALUE_INVALID,
    CKR_DEVICE_ERROR,
    CKR_FUNCTION_FAILED,
    CKR_FUNCTION_NOT_SUPPORTED,
    CKR_GENERAL_ERROR,
    CKR_HOST_MEMORY,
    CKR_KEY_FUNCTION_NOT_PERMITTED,
    CKR_KEY_TYPE_INCONSISTENT,
    CKR_MECHANISM_INVALID,
    CKR_MECHANISM_PARAM_INVALID,
    CKR_TEMPLATE_INCONSISTENT,
)

_KEYGEN_VECTORS = load_mlkem_keygen_vectors()
_ENCAP_VECTORS = load_mlkem_encap_vectors()
_DECAP_VECTORS = [*load_mlkem_decap_vectors(), *load_mlkem_rejection_vectors()]


def _skip_if_mlkem_capability_reject(exc: AssertionError, param_set: str, action: str) -> None:
    """Skip when PKCS#11 exposes no narrower discovery for this ML-KEM capability."""
    if is_known_error(exc, _MLKEM_CAPABILITY_REJECT_RVS):
        pytest.skip(f"ML-KEM {param_set} {action} not supported: {exc}")
    raise


def _xfail_if_mlkem_runtime_reject(exc: AssertionError, label: str) -> None:
    """xfail advertised ML-KEM operations that are rejected at runtime."""
    xfail_if_known_ckr(
        exc,
        _MLKEM_RUNTIME_REJECT_RVS,
        f"{label}: ML-KEM advertised but operation is not cleanly operational",
        holds_valid_key=True,
    )


def _require_same_secret(rs: Any, sent_handle: int, received_handle: int, vec_id: str) -> None:
    """Both sides must have the same 32 bytes. A secret that cannot be read is not compared."""
    label = f"{vec_id}: ML-KEM encapsulate/decapsulate shared-secret agreement"
    sent = read_value_if_given(rs, sent_handle, label=f"{vec_id}: encapsulated secret", secret=True)
    received = read_value_if_given(
        rs, received_handle, label=f"{vec_id}: decapsulated secret", secret=True
    )
    if sent is None or received is None:
        note(
            f"{label}: a secret cannot be read, so the two are not compared",
            ComplianceLevel.STANDARD,
            test_id=_enclosing_test_qualname(),
        )
        return
    assert_correct(
        actual=received,
        expected=sent,
        label=label,
        operation="C_DecapsulateKey",
        mechanism="ML_KEM",
    )
    if len(sent) != 32:
        fail_as(
            "wrong_result",
            kind="crypto",
            label=label,
            operation="C_EncapsulateKey",
            mechanism="ML_KEM",
            summary=f"{label}: the shared secret has {len(sent)} bytes, and not 32 (FIPS 203)",
        )


class TestMlKemKeyGen:
    """ML-KEM key generation tests using ACVP vectors."""

    @pytest.mark.parametrize("vec_id,vec", _KEYGEN_VECTORS, ids=[v[0] for v in _KEYGEN_VECTORS])
    def test_mlkem_keygen(self, p11_module_session: Any, vec_id: str, vec: dict[str, Any]) -> None:
        """Test ML-KEM keypair generation and roundtrip encap/decap."""
        rs = p11_module_session
        if not rs.has_mechanism("ML_KEM_KEY_PAIR_GEN"):
            pytest.skip("ML_KEM_KEY_PAIR_GEN not supported by module")

        param_set_name = vec["param_set"]
        skip_duplicate_pkcs11_input(vec, "ML-KEM KeyGen")

        pub_key = priv_key = secret_handle = decap_handle = 0
        # Generate keypair with specific parameter set.
        try:
            pub_key, priv_key = gen_keypair(
                rs.raw,
                rs.sh,
                mechanism=CKM_ML_KEM_KEY_PAIR_GEN,
                pub_base=[attr_ulong(CKA_PARAMETER_SET, vec["parameter_set"])],
                priv_base=[],
                public_attrs={CKA_ENCAPSULATE: True, CKA_TOKEN: False},
                # NOTE (fw#117): no CKA_SENSITIVE request -- encap/decap
                # handles only, never read, so the token chooses sensitivity.
                private_attrs={
                    CKA_DECAPSULATE: True,
                    CKA_TOKEN: False,
                    CKA_EXTRACTABLE: False,
                },
                pub_skip={CKA_PARAMETER_SET},
            )
        except AssertionError as exc:
            if is_known_error(exc, _MLKEM_CAPABILITY_REJECT_RVS):
                pytest.skip(f"ML-KEM {param_set_name} key generation not supported: {exc}")
            _xfail_if_mlkem_runtime_reject(exc, vec_id)
        try:
            assert pub_key != 0, f"{vec_id}: Public key handle is zero"
            assert priv_key != 0, f"{vec_id}: Private key handle is zero"
            mech = get_mlkem_mechanism(param_set_name)
            secret_handle, ciphertext = encapsulate_key(
                rs.raw, rs.sh, pub_key, mech, attrs=_SECRET_KEY_ATTRS
            )
            assert secret_handle != 0, f"{vec_id}: Secret key handle is zero"
            assert ciphertext, f"{vec_id}: Ciphertext is empty"

            decap_handle = decapsulate_key(
                rs.raw,
                rs.sh,
                priv_key,
                mech,
                ciphertext,
                attrs=_SECRET_KEY_ATTRS,
            )
            assert decap_handle != 0, f"{vec_id}: Decapsulated key handle is zero"
            _require_same_secret(rs, secret_handle, decap_handle, vec_id)

        except AssertionError as exc:
            _xfail_if_mlkem_runtime_reject(exc, vec_id)
        finally:
            destroy_quietly(rs.raw, rs.sh, secret_handle)
            destroy_quietly(rs.raw, rs.sh, decap_handle)
            destroy_quietly(rs.raw, rs.sh, pub_key)
            destroy_quietly(rs.raw, rs.sh, priv_key)


def _read_shared_secret(
    session: Any,
    handle: int,
    vec_id: str,
    vector: dict[str, Any],
    role: str,
    *,
    pending_peer: str | None = None,
    comparison: str = "pair comparison",
) -> bytes | None:
    """Record any unavailable or malformed readback; return only a proved value."""
    label = f"{vec_id}: ML-KEM {role} shared-secret readback; {comparison} not run"
    try:
        attrs = read_attributes(session.raw, session.sh, handle, [CKA_VALUE], verify_delivery=True)
    except CkrAssertionError as exc:
        classify(
            "not_operational" if exc.rv == CKR_FUNCTION_NOT_SUPPORTED else "oracle",
            kind="metadata",
            label=label,
            operation="C_GetAttributeValue",
            inherit_mechanism=False,
            expected=CKR_OK,
            actual=exc.rv,
            source=vector.get("_source"),
            vector_id=vector.get("_vector_id"),
            detail={"comparison": "not run", "unread_peer": pending_peer},
            summary=f"{label}: {ckr_name(exc.rv)}",
        )
        raise

    secret = attr_or_record(
        attrs,
        CKA_VALUE,
        label=label,
        reason="not_operational",
        inherit_mechanism=False,
        strict_delivery=True,
    )
    if secret is MISSING_ATTRIBUTE:
        return None
    # Even two equal empty values cannot witness a 32-byte ML-KEM key.
    if not isinstance(secret, bytes) or len(secret) != 32:
        record_as(
            "wrong_result",
            kind="metadata",
            label=label,
            operation="C_GetAttributeValue",
            inherit_mechanism=False,
            source=vector.get("_source"),
            vector_id=vector.get("_vector_id"),
            detail={
                "expected_bytes": 32,
                "observed_bytes": len(secret) if isinstance(secret, bytes) else None,
                "comparison": "not run",
            },
            summary=f"{label}: expected a 32-byte value",
        )
        return None
    return secret


def _fail_zero_mlkem_key_import(vec_id: str, vector: dict[str, Any], role: str) -> NoReturn:
    fail_as(
        "wrong_result",
        kind="metadata",
        label=f"{vec_id}: {role.capitalize()}-key import returned a zero handle",
        operation="C_CreateObject",
        inherit_mechanism=False,
        source=vector.get("_source"),
        vector_id=vector.get("_vector_id"),
        detail={"role": role, "handle": "zero"},
    )


class TestMlKemEncapsulate:
    """ML-KEM encapsulation tests using ACVP vectors."""

    @pytest.mark.parametrize("vec_id,vec", _ENCAP_VECTORS, ids=[v[0] for v in _ENCAP_VECTORS])
    def test_mlkem_encapsulate(
        self,
        p11_module_session: Any,
        vec_id: str,
        vec: dict[str, Any],
        request: pytest.FixtureRequest,
    ) -> None:
        """Check genuine public encapsulation even if private setup is unavailable.

        The module chooses its own randomness. Only the returned handle and
        ciphertext width are checked before an applicable private round trip.
        """
        rs = p11_module_session
        param_set = vec["param_set"]
        evidence: dict[str, Any] = {
            "schema": 1,
            "vector": vec_id,
            "parameter_set": param_set,
            "encapsulation_advertised": None,
            "encapsulation_shape": "not run",
            "public_import": "not run",
            "private_import": "not run",
            "private_import_ckr": None,
            "decapsulation_advertised": None,
            "decapsulation": "not run",
            "secret_comparison": "not run",
        }
        pub_key = priv_key = secret_handle = decap_handle = 0
        try:
            if not rs.has_mechanism("ML_KEM"):
                pytest.skip("ML_KEM mechanism not supported by module")
            evidence["encapsulation_advertised"] = rs.has_mechanism_flag("ML_KEM", CKF_ENCAPSULATE)
            if not evidence["encapsulation_advertised"]:
                pytest.skip("ML_KEM does not advertise CKF_ENCAPSULATE")

            evidence["public_import"] = "attempted"
            try:
                pub_key = import_pqc_public_key(
                    rs.raw,
                    rs.sh,
                    key_type=int(CKK_ML_KEM),
                    value=vec["ek"],
                    parameter_set=vec["parameter_set"],
                    attrs={CKA_ENCAPSULATE: True},
                )
            except AssertionError as exc:
                _skip_if_mlkem_capability_reject(exc, param_set, "public-key import")
            if pub_key == 0:
                evidence["public_import"] = "zero handle"
                _fail_zero_mlkem_key_import(vec_id, vec, "public")
            evidence["public_import"] = "accepted"

            mech = get_mlkem_mechanism(param_set)
            evidence["encapsulation_shape"] = "attempted"
            try:
                secret_handle, ciphertext = encapsulate_key(
                    rs.raw, rs.sh, pub_key, mech, attrs=_SECRET_KEY_ATTRS
                )
            except CkrAssertionError as exc:
                _xfail_if_mlkem_runtime_reject(exc, vec_id)
                raise
            if not secret_handle or not ciphertext or len(ciphertext) != len(vec["c"]):
                evidence["encapsulation_shape"] = "wrong shape"
            assert secret_handle != 0, f"{vec_id}: Secret key handle is zero"
            assert ciphertext, f"{vec_id}: Ciphertext is empty"
            assert len(ciphertext) == len(vec["c"]), (
                f"{vec_id}: Ciphertext len mismatch: "
                f"expected {len(vec['c'])}, got {len(ciphertext)}"
            )
            evidence["encapsulation_shape"] = "checked"

            # This property is a public shape check, never a comparison
            # of randomized encap bytes or evidence of a private operation.
            if "dk" not in vec:
                return
            evidence["decapsulation_advertised"] = rs.has_mechanism_flag("ML_KEM", CKF_DECAPSULATE)
            if not evidence["decapsulation_advertised"]:
                pytest.skip("ML_KEM public shape checked; CKF_DECAPSULATE not advertised")

            evidence["private_import"] = "attempted"
            try:
                priv_key = import_pqc_private_key(
                    rs.raw,
                    rs.sh,
                    key_type=int(CKK_ML_KEM),
                    value=vec["dk"],
                    parameter_set=vec["parameter_set"],
                    attrs={CKA_DECAPSULATE: True},
                )
            except CkrAssertionError as exc:
                evidence["private_import"] = "refused"
                evidence["private_import_ckr"] = ckr_name(exc.rv)
                _skip_if_mlkem_capability_reject(
                    exc, param_set, "private-key import (public encapsulation shape checked)"
                )
                raise
            if priv_key == 0:
                evidence["private_import"] = "zero handle"
                _fail_zero_mlkem_key_import(vec_id, vec, "private")
            evidence["private_import"] = "accepted"
            evidence["decapsulation"] = "attempted"
            try:
                decap_handle = decapsulate_key(
                    rs.raw,
                    rs.sh,
                    priv_key,
                    mech,
                    ciphertext,
                    attrs=_SECRET_KEY_ATTRS,
                )
                assert decap_handle != 0, f"{vec_id}: Decapsulated key handle is zero"
            except AssertionError as exc:
                _xfail_if_mlkem_runtime_reject(exc, vec_id)
                raise
            evidence["decapsulation"] = "performed"

            encap_secret = _read_shared_secret(
                rs, secret_handle, vec_id, vec, "encapsulated", pending_peer="decapsulated"
            )
            decap_secret = _read_shared_secret(rs, decap_handle, vec_id, vec, "decapsulated")
            if encap_secret is None or decap_secret is None:
                return
            evidence["secret_comparison"] = (
                "matched" if encap_secret == decap_secret else "mismatch"
            )
            assert_correct(
                actual=decap_secret,
                expected=encap_secret,
                label=f"{vec_id}: ML-KEM encapsulate/decapsulate shared-secret agreement",
                operation="C_DecapsulateKey",
                mechanism="ML_KEM",
                source=vec.get("_source"),
                vector_id=vec.get("_vector_id"),
            )
        finally:
            request.node.user_properties.append(("pkcs11_mlkem_encapsulation_v1", evidence))
            destroy_quietly(rs.raw, rs.sh, pub_key)
            destroy_quietly(rs.raw, rs.sh, priv_key)
            destroy_quietly(rs.raw, rs.sh, secret_handle)
            destroy_quietly(rs.raw, rs.sh, decap_handle)


class TestMlKemDecapsulate:
    """ML-KEM decapsulation tests using ACVP vectors."""

    @pytest.mark.parametrize("vec_id,vec", _DECAP_VECTORS, ids=[v[0] for v in _DECAP_VECTORS])
    def test_mlkem_decapsulate(
        self, p11_module_session: Any, vec_id: str, vec: dict[str, Any]
    ) -> None:
        """Test ML-KEM decapsulation using ACVP vectors.

        Imports the private key from the vector and verifies that
        decapsulation recovers the expected shared secret.
        """
        rs = p11_module_session
        param_set = vec["param_set"]

        if not rs.has_mechanism("ML_KEM"):
            pytest.skip("ML_KEM mechanism not supported by module")

        case = f" ({vec['reason']})" if vec.get("reason") else ""
        priv_key = 0
        decap_handle = 0
        try:
            priv_key = import_pqc_private_key(
                rs.raw,
                rs.sh,
                key_type=int(CKK_ML_KEM),
                value=vec["dk"],
                parameter_set=vec["parameter_set"],
                attrs={CKA_DECAPSULATE: True},
            )
        except AssertionError as exc:
            _skip_if_mlkem_capability_reject(exc, param_set, "private-key import")

        try:
            try:
                mech = get_mlkem_mechanism(param_set)
                decap_handle = decapsulate_key(
                    rs.raw,
                    rs.sh,
                    priv_key,
                    mech,
                    vec["c"],
                    attrs=_SECRET_KEY_ATTRS,
                )
                assert decap_handle != 0, f"{vec_id}: Decapsulated key handle is zero"
            except AssertionError as exc:
                _xfail_if_mlkem_runtime_reject(exc, f"{vec_id}{case}")
                raise

            # The fixed corpus loader admits only rows with an expected answer.
            # Keep the old observation-only path for a caller without one.
            if "k" in vec:
                secret = _read_shared_secret(
                    rs,
                    decap_handle,
                    vec_id,
                    vec,
                    "decapsulated",
                    comparison="known-answer comparison",
                )
                if secret is None:
                    return
                assert_correct(
                    actual=secret,
                    expected=vec["k"],
                    label=f"{vec_id}: ML-KEM decapsulated shared secret{case}",
                    operation="C_DecapsulateKey",
                    mechanism="ML_KEM",
                    source=vec.get("_source"),
                    vector_id=vec.get("_vector_id"),
                )
        finally:
            destroy_quietly(rs.raw, rs.sh, priv_key)
            destroy_quietly(rs.raw, rs.sh, decap_handle)
