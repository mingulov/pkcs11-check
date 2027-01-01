"""EC public key import coherence: a CKR_OK C_CreateObject must be honored.

A module may cleanly reject an unsupported curve at import (skip — capability
absent). What it must NOT do is claim success and not honor it: some modules
accept a foreign-curve public key with CKR_OK while binding the stored key to
a different curve: the resulting object is incoherent (C_GetAttributeValue
returns CKR_OBJECT_HANDLE_INVALID; C_VerifyInit returns CKR_KEY_HANDLE_INVALID).
Claimed success that is not honored is a lifecycle self-contradiction
(classification model): ``fail``, never xfail/skip.

KAT suites (e.g. Wycheproof ECDSA) skip vectors of such curves via the same
effect check (``ec_public_key_binding_defect``); this is the single dedicated
test that turns the underlying contradiction into a reported failure.
"""

from __future__ import annotations

from typing import Any

import pytest

from pkcs11_check.classification import classify, xfail_as
from pkcs11_check.raw.ec import encode_named_curve_parameters
from pkcs11_check.raw.recipes import destroy_quietly, import_ec_public_key
from pkcs11_check.raw.rv import CkrAssertionError, ckr_name
from pkcs11_check.raw.types_std import CKA_VERIFY, CKR_OK, CKR_TEMPLATE_INCONSISTENT
from pkcs11_check.testcases._ec_forms import says_no_compressed_points
from pkcs11_check.testcases._wrong_refusal import refuses_the_request
from pkcs11_check.testcases.conftest import (
    ec_public_key_binding_defect,
    import_ec_public_key_negotiated,
    is_known_error,
    reject_or_classify,
    skip_refused,
)
from pkcs11_check.testcases.wycheproof.test_wycheproof_ecdsa import (
    _CURVE_UNSUPPORTED_CKRS,
    _EC_PUBLIC_IMPORT_UNSUPPORTED_CKRS,
)

REQUIRED_MECHANISMS = ["ECDSA"]
_WITH_A_PUBLIC_POINT = ("ECDSA", "ECDH1_DERIVE", "ECDH_AES_KEY_WRAP")

# Fixed valid uncompressed public points (generated with `cryptography`).
_CURVE_POINTS = {
    "secp256r1": "0461b71a975c53edeb10c3e29e83a197a0f8d4ca600e2b6f396d40282deccd34"
    "6273965b65b3471bfbd932837f75e09d6f1b9bb92c68737625d0ba933e126ec828",
    "secp256k1": "04342d07856dd253aa0e516c9ed538b9c8c25bd590d1d1c8db365d6fe64f3d7d"
    "5544af5abb0a38a06abadadc1c9327e03ae51e5623bff07fd8db6baa67c1ce0581",
    "secp224r1": "04317190606c7c82ab8f59331a364228ce1cb931226f2f6c22d59ab0864ee5e0"
    "2e95e5a33cbeed1291ef0ed3973418b4c93d799defbc7ceac9",
    "brainpoolP256r1": "046b0faeaddd32f7f4096663033785cc6c5d4a40e43cd8a4287acf39f6"
    "9311d1ff0e0e902476c140921802eaed84b1d0739f33255d5fe4c35665b6d53da54611a1",
}


@pytest.mark.parametrize("curve", sorted(_CURVE_POINTS))
def test_ec_public_key_import_is_coherent(p11_module_session: Any, curve: str) -> None:
    """If C_CreateObject claims CKR_OK for an EC public key, the object must be
    coherent: attribute readback works and CKA_EC_PARAMS round-trips."""
    rs = p11_module_session
    if not rs.has_mechanism("ECDSA"):
        pytest.skip("ECDSA not supported by module")

    ec_params = encode_named_curve_parameters(curve)
    point = bytes.fromhex(_CURVE_POINTS[curve])
    ec_point_der = bytes([0x04, len(point)]) + point

    try:
        handle = import_ec_public_key_negotiated(
            rs,
            ec_params=ec_params,
            ec_point=ec_point_der,
            attrs={CKA_VERIFY: True},
            purpose=f"EC import coherence {curve}",
        )
    except CkrAssertionError as exc:
        if is_known_error(exc, _CURVE_UNSUPPORTED_CKRS + _EC_PUBLIC_IMPORT_UNSUPPORTED_CKRS):
            skip_refused(
                exc.rv,
                f"Module cleanly rejects {curve} import: {exc}",
                label=f"import of a {curve} public key",
                operation="C_CreateObject",
            )
        raise

    try:
        defect = ec_public_key_binding_defect(rs, handle, ec_params)
        if defect:
            classify(
                "self_contradiction",
                kind="lifecycle",
                label=f"EC import coherence {curve}",
                operation="C_CreateObject",
                summary=(
                    f"{curve}: C_CreateObject returned CKR_OK but the object is not "
                    f"honored (lifecycle self-contradiction): {defect}"
                ),
            )
    finally:
        destroy_quietly(rs.raw, rs.sh, handle)


def test_compressed_point_without_its_flag(p11_module_session: Any) -> None:
    """v3.2, 6.3: an attempt to create an EC key "of an unsupported form" should fail with
    CKR_TEMPLATE_INCONSISTENT. CKF_EC_COMPRESS names a token that has the compressed form."""
    rs = p11_module_session
    asked = [name for name in _WITH_A_PUBLIC_POINT if rs.has_mechanism(name)]
    if not asked or not all(says_no_compressed_points(rs, name) for name in asked):
        pytest.skip("the token does not say that it has no compressed points")
    parameters = encode_named_curve_parameters("secp256r1")
    usual = bytes.fromhex(_CURVE_POINTS["secp256r1"])
    label = "import of an EC public key with a compressed point"

    def create(point: bytes) -> CkrAssertionError | None:
        try:
            handle = import_ec_public_key(
                rs.raw,
                rs.sh,
                ec_params=parameters,
                ec_point=bytes([4, len(point)]) + point,
                attrs={CKA_VERIFY: True},
            )
        except CkrAssertionError as exc:
            if not refuses_the_request(exc.rv):
                raise
            return exc
        destroy_quietly(rs.raw, rs.sh, handle)
        return None

    if refused := create(usual):
        skip_refused(
            refused.rv,
            f"the same key with the usual point is refused: {ckr_name(refused.rv)}",
            label="import of a secp256r1 public key",
            operation="C_CreateObject",
        )
    refused = create(bytes([2 + usual[-1] % 2]) + usual[1:33])
    if refused is None:
        xfail_as(
            "undeclared_capability",
            kind="metadata",
            label=label,
            operation="C_CreateObject",
            expected="CKR_TEMPLATE_INCONSISTENT",
            actual=CKR_OK,
            summary=f"{label}: taken, but no mechanism has CKF_EC_COMPRESS",
        )
    reject_or_classify(
        refused,
        (CKR_TEMPLATE_INCONSISTENT,),
        label=label,
        kind="metadata",
        operation="C_CreateObject",
    )
