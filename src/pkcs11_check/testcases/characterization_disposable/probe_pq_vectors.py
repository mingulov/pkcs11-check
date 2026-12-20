"""Fixed NIST ACVP positive SLH-DSA Verify without provider-generated prerequisites."""

import hashlib
import json
from dataclasses import dataclass
from importlib.resources import files

import pytest

from pkcs11_check.raw import types_std as ck
from pkcs11_check.raw.pack_mechanisms import mech_hash_sign_context, mech_sign_context
from pkcs11_check.raw.recipes import import_pqc_public_key
from pkcs11_check.testcases.characterization._measure import (
    PublicFields,
    RecordProperty,
    public_vector_or_skip,
)
from pkcs11_check.testcases.characterization_disposable._crypto import (
    CryptoObservation,
    OwnedObjects,
)
from pkcs11_check.testcases.characterization_disposable._crypto import (
    disposable_objects as disposable_objects,  # pytest fixture
)
from pkcs11_check.testcases.characterization_disposable.probe_verify import verify_positive


@dataclass(frozen=True)
class PublicVector:
    """Only public signing inputs and result; no generator seed or private key."""

    prehash: str | None
    public: bytes
    message: bytes
    context: bytes
    signature: bytes


def load_positive_vector(vector_id: int) -> PublicVector:
    """Load one NIST ACVP sigVer row whose matching expected result is true."""
    path = files(__package__).joinpath("public_slhdsa_signatures.json")
    if not path.is_file():
        pytest.skip("Bundled fixed positive SLH-DSA signature is unavailable")
    doc = json.loads(path.read_text(encoding="utf-8"))
    row = doc["vectors"][str(vector_id)]
    if doc["version"] != 1 or row["parameter_set"] != "SLH-DSA-SHA2-128s":
        raise RuntimeError("Bundled SLH-DSA vector does not match the reviewed contract")
    vector = PublicVector(
        row["prehash"],
        bytes.fromhex(row["public_hex"]),
        bytes.fromhex(row["message_hex"]),
        bytes.fromhex(row["context_hex"]),
        bytes.fromhex(row["signature_hex"]),
    )
    if len(vector.public) != 32 or len(vector.signature) != 7856 or len(vector.context) > 255:
        raise RuntimeError("Bundled SLH-DSA vector does not have the standard public widths")
    return vector


_FORMS = {
    "pure": ck.CKM_SLH_DSA,
    "external-sha3_256": ck.CKM_HASH_SLH_DSA,
    "named-sha3_256": ck.CKM_HASH_SLH_DSA_SHA3_256,
}


@pytest.mark.parametrize(
    ("vector_id", "form"),
    ((258, "pure"), (271, "external-sha3_256"), (271, "named-sha3_256")),
)
def test_slhdsa_verify_acvp_public_signature(
    disposable_objects: OwnedObjects,
    record_property: RecordProperty,
    vector_id: int,
    form: str,
) -> None:
    """Same fixed positive prehash vector crosses both generic and named call shapes."""
    s = disposable_objects.session
    mech = _FORMS[form]
    vector = public_vector_or_skip(
        lambda: load_positive_vector(vector_id),
        record_property,
        "C_Verify",
        mech,
    )
    if vector.prehash != (None if form == "pure" else "SHA3-256"):
        raise RuntimeError("Bundled SLH-DSA signature and requested input form do not agree")
    message = vector.message
    params: PublicFields = {
        "parameter_set": "SLH-DSA-SHA2-128s",
        "key_type": "CKK_SLH_DSA",
        "key_usage": "verify",
        "message_length": len(vector.message),
        "context_length": len(vector.context),
        "signature_length": len(vector.signature),
        "mechanism_parameters": "explicit",
        "input_form": "provider_message",
        "check_method": "known_answer",
    }
    context = vector.context or None
    if form == "external-sha3_256":
        message = hashlib.sha3_256(message).digest()
        params["input_form"] = "host_digest"
        packed = mech_hash_sign_context(mech, ck.CKM_SHA3_256, context=context)
    else:
        packed = mech_sign_context(mech, context=context)
    if vector.prehash:
        params["digest_name"] = "sha3_256"
    params["input_length"] = len(message)
    obs = CryptoObservation(
        "C_Verify",
        mech,
        params,
        f"nist-acvp-slh-dsa-sigver-tc{vector_id}",
        record_property,
        import_key_encoding="slhdsa-raw-public-value",
    )
    obs.no_operation_if_unadvertised(s)
    obs.require_functions(
        s,
        "C_GetMechanismInfo",
        "C_CreateObject",
        "C_DestroyObject",
        "C_VerifyInit",
        "C_Verify",
        check_flag=True,
    )
    verify_positive(
        disposable_objects,
        obs,
        lambda: import_pqc_public_key(
            s.raw,
            s.sh,
            key_type=int(ck.CKK_SLH_DSA),
            value=vector.public,
            parameter_set=int(ck.CKP_SLH_DSA_SHA2_128S),
            attrs={ck.CKA_TOKEN: False, ck.CKA_PRIVATE: False, ck.CKA_VERIFY: True},
        ),
        packed,
        message,
        vector.signature,
    )
