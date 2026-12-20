"""Fixed NIST ACVP positive PQ Verify without provider-generated prerequisites."""

import hashlib
import json
from dataclasses import dataclass
from importlib.resources import files
from typing import NamedTuple

import pytest

from pkcs11_check.raw import types_std as ck
from pkcs11_check.raw.pack_mechanisms import mech_hash_sign_context, mech_sign_context
from pkcs11_check.raw.recipes import import_pqc_public_key
from pkcs11_check.testcases.characterization._measure import (
    PublicFields,
    RecordProperty,
    not_attempted,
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


class KeyForm(NamedTuple):
    key_type: ck.CKK
    parameter: ck.CKP
    public_width: int
    signature_width: int


_KEYS = {
    "ML-DSA-44": KeyForm(ck.CKK_ML_DSA, ck.CKP_ML_DSA_44, 1312, 2420),
    "ML-DSA-65": KeyForm(ck.CKK_ML_DSA, ck.CKP_ML_DSA_65, 1952, 3309),
    "ML-DSA-87": KeyForm(ck.CKK_ML_DSA, ck.CKP_ML_DSA_87, 2592, 4627),
    "SLH-DSA-SHA2-128s": KeyForm(ck.CKK_SLH_DSA, ck.CKP_SLH_DSA_SHA2_128S, 32, 7856),
    "SLH-DSA-SHA2-128f": KeyForm(ck.CKK_SLH_DSA, ck.CKP_SLH_DSA_SHA2_128F, 32, 17088),
    "SLH-DSA-SHAKE-192s": KeyForm(ck.CKK_SLH_DSA, ck.CKP_SLH_DSA_SHAKE_192S, 48, 16224),
    "SLH-DSA-SHAKE-128s": KeyForm(ck.CKK_SLH_DSA, ck.CKP_SLH_DSA_SHAKE_128S, 32, 7856),
    "SLH-DSA-SHA2-192s": KeyForm(ck.CKK_SLH_DSA, ck.CKP_SLH_DSA_SHA2_192S, 48, 16224),
    "SLH-DSA-SHA2-256f": KeyForm(ck.CKK_SLH_DSA, ck.CKP_SLH_DSA_SHA2_256F, 64, 49856),
    "SLH-DSA-SHA2-192f": KeyForm(ck.CKK_SLH_DSA, ck.CKP_SLH_DSA_SHA2_192F, 48, 35664),
    "SLH-DSA-SHA2-256s": KeyForm(ck.CKK_SLH_DSA, ck.CKP_SLH_DSA_SHA2_256S, 64, 29792),
    "SLH-DSA-SHAKE-128f": KeyForm(ck.CKK_SLH_DSA, ck.CKP_SLH_DSA_SHAKE_128F, 32, 17088),
    "SLH-DSA-SHAKE-192f": KeyForm(ck.CKK_SLH_DSA, ck.CKP_SLH_DSA_SHAKE_192F, 48, 35664),
    "SLH-DSA-SHAKE-256f": KeyForm(ck.CKK_SLH_DSA, ck.CKP_SLH_DSA_SHAKE_256F, 64, 49856),
    "SLH-DSA-SHAKE-256s": KeyForm(ck.CKK_SLH_DSA, ck.CKP_SLH_DSA_SHAKE_256S, 64, 29792),
}

# One smallest pinned positive pure/external case per previously uncovered set.
_SLH_ADDITIONAL_PURE_IDS = (33, 98, 120, 148, 309, 405)


class DigestForm(NamedTuple):
    acvp_name: str
    digest: ck.CKM | None
    named_ml: ck.CKM | None
    named_slh: ck.CKM | None


_HASH = {
    "sha224": DigestForm(
        "SHA2-224", ck.CKM_SHA224, ck.CKM_HASH_ML_DSA_SHA224, ck.CKM_HASH_SLH_DSA_SHA224
    ),
    "sha256": DigestForm(
        "SHA2-256", ck.CKM_SHA256, ck.CKM_HASH_ML_DSA_SHA256, ck.CKM_HASH_SLH_DSA_SHA256
    ),
    "sha384": DigestForm(
        "SHA2-384", ck.CKM_SHA384, ck.CKM_HASH_ML_DSA_SHA384, ck.CKM_HASH_SLH_DSA_SHA384
    ),
    "sha512": DigestForm(
        "SHA2-512", ck.CKM_SHA512, ck.CKM_HASH_ML_DSA_SHA512, ck.CKM_HASH_SLH_DSA_SHA512
    ),
    "sha3_224": DigestForm(
        "SHA3-224", ck.CKM_SHA3_224, ck.CKM_HASH_ML_DSA_SHA3_224, ck.CKM_HASH_SLH_DSA_SHA3_224
    ),
    "sha3_256": DigestForm(
        "SHA3-256", ck.CKM_SHA3_256, ck.CKM_HASH_ML_DSA_SHA3_256, ck.CKM_HASH_SLH_DSA_SHA3_256
    ),
    "sha3_512": DigestForm(
        "SHA3-512", ck.CKM_SHA3_512, ck.CKM_HASH_ML_DSA_SHA3_512, ck.CKM_HASH_SLH_DSA_SHA3_512
    ),
    # The SHA-512/t algorithms have their own digest IDs, but no named
    # HashML/HashSLH mechanism in PKCS #11 v3.2.
    "sha512_224": DigestForm("SHA2-512/224", ck.CKM_SHA512_224, None, None),
    "sha512_256": DigestForm("SHA2-512/256", ck.CKM_SHA512_256, None, None),
    # PKCS #11 v3.2 has named signature mechanisms, but no standalone SHAKE
    # digest identifier to marshal in CK_HASH_SIGN_ADDITIONAL_CONTEXT.
    "shake128": DigestForm(
        "SHAKE-128", None, ck.CKM_HASH_ML_DSA_SHAKE128, ck.CKM_HASH_SLH_DSA_SHAKE128
    ),
    "shake256": DigestForm(
        "SHAKE-256", None, ck.CKM_HASH_ML_DSA_SHAKE256, ck.CKM_HASH_SLH_DSA_SHAKE256
    ),
}


@dataclass(frozen=True)
class PublicVector:
    """Only public signing inputs and result; no generator seed or private key."""

    parameter_set: str
    prehash: str | None
    public: bytes
    message: bytes
    context: bytes
    signature: bytes


def load_positive_vector(vector_id: int, family: str = "slh") -> PublicVector:
    """Load one NIST ACVP sigVer row whose matching expected result is true."""
    name = {
        "ml": "public_mldsa_signatures.json",
        "slh": (
            "public_slhdsa_pure_signatures.json"
            if vector_id in _SLH_ADDITIONAL_PURE_IDS
            else "public_slhdsa_signatures.json"
        ),
    }[family]
    path = files(__package__).joinpath(name)
    if not path.is_file():
        pytest.skip("Bundled fixed positive PQ signature is unavailable")
    doc = json.loads(path.read_text(encoding="utf-8"))
    row = doc["vectors"][str(vector_id)]
    key = _KEYS[row["parameter_set"]]
    if doc["version"] != 1 or key.key_type != (ck.CKK_ML_DSA if family == "ml" else ck.CKK_SLH_DSA):
        raise RuntimeError("Bundled PQ vector does not match the reviewed contract")
    vector = PublicVector(
        row["parameter_set"],
        row["prehash"],
        bytes.fromhex(row["public_hex"]),
        bytes.fromhex(row["message_hex"]),
        bytes.fromhex(row["context_hex"]),
        bytes.fromhex(row["signature_hex"]),
    )
    if (
        len(vector.public) != key.public_width
        or len(vector.signature) != key.signature_width
        or len(vector.context) > 255
        or len(vector.message) > 8192
    ):
        raise RuntimeError("Bundled PQ vector does not have the reviewed public widths")
    return vector


def _verify_acvp_public_signature(
    disposable_objects: OwnedObjects,
    record_property: RecordProperty,
    vector_id: int,
    form: str,
    family: str,
) -> None:
    s = disposable_objects.session
    ml = family == "ml"
    digest_name = ""
    digest = None
    external = False
    if form == "pure":
        mech = ck.CKM_ML_DSA if ml else ck.CKM_SLH_DSA
    else:
        route, digest_name = form.split("-", 1)
        digest = _HASH[digest_name]
        if route == "external" and digest.digest is not None:
            external = True
            mech = ck.CKM_HASH_ML_DSA if ml else ck.CKM_HASH_SLH_DSA
        elif route == "named":
            named = digest.named_ml if ml else digest.named_slh
            if named is None:
                raise RuntimeError(
                    "The published digest has no named PKCS #11 PQ signature mechanism"
                )
            mech = named
        else:
            raise RuntimeError("Unreviewed PQ digest input form")
    vector = public_vector_or_skip(
        lambda: load_positive_vector(vector_id, family),
        record_property,
        "C_Verify",
        mech,
    )
    if vector.prehash != (digest.acvp_name if digest is not None else None):
        raise RuntimeError("Bundled PQ signature and requested input form do not agree")
    key = _KEYS[vector.parameter_set]
    message = vector.message
    params: PublicFields = {
        "parameter_set": vector.parameter_set,
        "key_type": str(key.key_type),
        "key_usage": "verify",
        "message_length": len(vector.message),
        "context_length": len(vector.context),
        "signature_length": len(vector.signature),
        "mechanism_parameters": "explicit",
        "input_form": "provider_message",
        "check_method": "known_answer",
    }
    context = vector.context or None
    if external:
        assert digest is not None and digest.digest is not None
        try:
            message = hashlib.new(digest_name, message).digest()
        except ValueError:
            not_attempted(record_property, "C_Verify", mech, "single", "host_oracle_unavailable")
        params["input_form"] = "host_digest"
        packed = mech_hash_sign_context(mech, digest.digest, context=context)
    else:
        packed = mech_sign_context(mech, context=context)
    if digest is not None:
        params["digest_name"] = digest_name
    params["input_length"] = len(message)
    obs = CryptoObservation(
        "C_Verify",
        mech,
        params,
        f"nist-acvp-{family}-dsa-sigver-tc{vector_id}",
        record_property,
        import_key_encoding="mldsa-raw-public-value" if ml else "slhdsa-raw-public-value",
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
            key_type=int(key.key_type),
            value=vector.public,
            parameter_set=int(key.parameter),
            attrs={ck.CKA_TOKEN: False, ck.CKA_PRIVATE: False, ck.CKA_VERIFY: True},
        ),
        packed,
        message,
        vector.signature,
    )


@pytest.mark.parametrize(
    ("vector_id", "form"),
    (
        (258, "pure"),
        (271, "external-sha3_256"),
        (271, "named-sha3_256"),
        (15, "named-shake128"),
        (380, "external-sha384"),
        (380, "named-sha384"),
        (351, "external-sha512_224"),
        (295, "external-sha512_256"),
        (75, "external-sha3_512"),
        (75, "named-sha3_512"),
        *((case, "pure") for case in _SLH_ADDITIONAL_PURE_IDS),
    ),
)
def test_slhdsa_verify_acvp_public_signature(
    disposable_objects: OwnedObjects, record_property: RecordProperty, vector_id: int, form: str
) -> None:
    """Verify fixed SLH-DSA positive signatures with the selected public call shape."""
    _verify_acvp_public_signature(disposable_objects, record_property, vector_id, form, "slh")


@pytest.mark.parametrize(
    ("vector_id", "form"),
    (
        (16, "named-shake256"),
        (19, "external-sha3_224"),
        (19, "named-sha3_224"),
        (23, "external-sha512"),
        (23, "named-sha512"),
        (55, "external-sha224"),
        (55, "named-sha224"),
        (82, "external-sha256"),
        (82, "named-sha256"),
        (90, "external-sha3_256"),
        (90, "named-sha3_256"),
    ),
)
def test_mldsa_verify_acvp_public_signature(
    disposable_objects: OwnedObjects, record_property: RecordProperty, vector_id: int, form: str
) -> None:
    """Verify fixed HashML-DSA positive signatures on all three ML-DSA key sets."""
    _verify_acvp_public_signature(disposable_objects, record_property, vector_id, form, "ml")
