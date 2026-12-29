"""Verify fixed external signatures with exact public-key and input representations."""

import hashlib
import json
from collections.abc import Callable
from dataclasses import replace
from importlib.resources import files
from typing import Any, Literal

import pytest

from pkcs11_check.raw import types_std as ck
from pkcs11_check.raw.pack import PackedMechanism, mech_simple
from pkcs11_check.raw.pack_mechanisms import mech_eddsa, mech_pss, mech_sign_context
from pkcs11_check.raw.recipes import (
    create_object,
    import_ec_public_key,
    import_pqc_public_key,
    import_rsa_public_key,
    to_ubyte_buf,
)
from pkcs11_check.raw.rv import expect_rv
from pkcs11_check.raw.types_std import (
    CKA_PRIVATE,
    CKA_TOKEN,
    CKA_VERIFY,
    CKG_MGF1_SHA224,
    CKG_MGF1_SHA256,
    CKG_MGF1_SHA384,
    CKG_MGF1_SHA512,
    CKK_EC,
    CKK_EC_EDWARDS,
    CKK_ML_DSA,
    CKM_ECDSA,
    CKM_ECDSA_SHA3_256,
    CKM_ECDSA_SHA256,
    CKM_ECDSA_SHA384,
    CKM_EDDSA,
    CKM_ML_DSA,
    CKM_RSA_PKCS_PSS,
    CKM_SHA224,
    CKM_SHA224_RSA_PKCS_PSS,
    CKM_SHA256,
    CKM_SHA256_RSA_PKCS_PSS,
    CKM_SHA384,
    CKM_SHA384_RSA_PKCS_PSS,
    CKM_SHA512,
    CKM_SHA512_RSA_PKCS_PSS,
    CKP_ML_DSA_44,
    CKP_ML_DSA_65,
    CKP_ML_DSA_87,
    CKR_OK,
    CKR_SIGNATURE_INVALID,
    CKR_SIGNATURE_LEN_RANGE,
)
from pkcs11_check.testcases._eddsa_public_key import der_wrap_eddsa_public_key
from pkcs11_check.testcases.characterization._measure import (
    OBSERVATION_PROPERTY,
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

_PSS_IDS = (
    "rsa2048-sha224-mgf-sha224-salt0",
    "rsa2048-sha224-mgf-sha224-salt20",
    "rsa2048-sha256-mgf-sha256-salt32-msg0",
    "rsa2048-sha256-mgf-sha256-salt32-msg5",
    "rsa2048-sha256-mgf-sha256-salt32-msg245",
    "rsa2048-sha256-mgf-sha384-salt32",
    "rsa3072-sha256-mgf-sha256-salt32",
    "rsa4096-sha384-mgf-sha384-salt48",
    "rsa4096-sha512-mgf-sha512-salt32",
    "rsa4096-sha512-mgf-sha512-salt64",
)
_PSS_MECHANISMS = {
    "sha224": (CKM_SHA224, CKM_SHA224_RSA_PKCS_PSS, CKG_MGF1_SHA224),
    "sha256": (CKM_SHA256, CKM_SHA256_RSA_PKCS_PSS, CKG_MGF1_SHA256),
    "sha384": (CKM_SHA384, CKM_SHA384_RSA_PKCS_PSS, CKG_MGF1_SHA384),
    "sha512": (CKM_SHA512, CKM_SHA512_RSA_PKCS_PSS, CKG_MGF1_SHA512),
}
_ECDSA_IDS = ("p256-sha256", "p256-sha3_256", "p384-sha384")
_ECDSA_MECHANISMS = {
    "sha256": CKM_ECDSA_SHA256,
    "sha384": CKM_ECDSA_SHA384,
    "sha3_256": CKM_ECDSA_SHA3_256,
}
_OID = {
    "P-256": bytes.fromhex("06082a8648ce3d030107"),
    "P-384": bytes.fromhex("06052b81040022"),
    "Ed25519": bytes.fromhex("06032b6570"),
    "Ed448": bytes.fromhex("06032b6571"),
}
_RFC8032_VERIFY_IDS = (
    "ed25519ctx-foo",
    "ed25519ctx-bar",
    "ed25519ph-abc",
    "ed448-rfc8032-one-byte",
    "ed448-rfc8032-context",
    "ed448ph-abc",
    "ed448ph-abc-context",
)
# These RFC 8032 curveName choices are distinct from the RFC 8410 pure-mode OIDs.
_EDWARDS_CURVE_NAME = {
    "Ed25519": b"\x13\x0cedwards25519",
    "Ed448": b"\x13\x0aedwards448",
}
_MLDSA_IDS = ("mldsa44-empty", "mldsa65-empty", "mldsa65-context", "mldsa87-empty")
_MLDSA_SETS = {"ML-DSA-44": CKP_ML_DSA_44, "ML-DSA-65": CKP_ML_DSA_65, "ML-DSA-87": CKP_ML_DSA_87}
_VERIFY_USAGE = {CKA_TOKEN: False, CKA_PRIVATE: False, CKA_VERIFY: True}
_VERIFY_REJECT = (int(CKR_SIGNATURE_INVALID), int(CKR_SIGNATURE_LEN_RANGE))


def public_vector(vector_id: str) -> dict[str, Any]:
    """Get an exact packaged positive public row, not a provider-produced signature."""
    path = files(__package__).joinpath("public_signatures.json")
    if not path.is_file():
        pytest.skip("Bundled public signature dataset unavailable; verification not attempted")
    doc = json.loads(path.read_text(encoding="utf-8"))
    row = doc["vectors"].get(vector_id) if doc["version"] == 1 else None
    if row is None:
        pytest.skip("Exact public signature unavailable; verification not attempted")
    assert isinstance(row, dict)
    return row


def verify_positive(
    objects: OwnedObjects,
    obs: CryptoObservation,
    create: Callable[[], int],
    packed: PackedMechanism,
    data: bytes,
    signature: bytes,
) -> None:
    """Preserve the exact CK_RV instead of the bool-only verify recipe's coalescing."""
    s = objects.session
    obs.no_operation_if_unadvertised(s)
    obs.require_functions(s, "C_CreateObject", "C_DestroyObject", "C_VerifyInit", "C_Verify")
    key = obs.import_handle(objects, create)

    rv = s.raw.C_VerifyInit(s.sh, packed.byref(), key)
    if rv != CKR_OK:
        if not obs.refusal_if_measured(int(rv), "C_VerifyInit"):
            expect_rv(rv, CKR_OK, operation="C_VerifyInit")
        return
    message_buf = to_ubyte_buf(data)
    signature_buf = to_ubyte_buf(signature)
    rv = s.raw.C_Verify(s.sh, message_buf, len(data), signature_buf, len(signature))
    if rv != CKR_OK:
        if not obs.refusal_if_measured(int(rv), "C_Verify", extra_rejections=_VERIFY_REJECT):
            expect_rv(rv, CKR_OK, operation="C_Verify")
        return
    obs.complete(comparison="match")


def with_either_point(
    obs: CryptoObservation,
    create: Callable[[bytes], int],
    point: bytes,
    verify: Callable[[CryptoObservation, Callable[[], int]], None],
) -> None:
    """``verify`` with the raw public key of an Edwards curve, and with a DER encoded one if needed.

    Some modules import both forms and can use only the DER encoded one. They call a correct
    signature invalid with the other. If neither form works, the first answer is the result.
    """
    raw: list[tuple[str, object]] = []
    der: list[tuple[str, object]] = []

    def attempt(form: str, value: bytes, seen: list[tuple[str, object]]) -> None:
        verify(
            replace(
                obs,
                parameters={**obs.parameters, "point_encoding": form},
                record_property=lambda name, record: seen.append((name, record)),
            ),
            lambda: create(value),
        )

    def outcomes(seen: list[tuple[str, object]]) -> list[dict[str, Any]]:
        return [each for name, each in seen if name == OBSERVATION_PROPERTY and type(each) is dict]

    kept = raw
    try:
        attempt("raw", point, raw)
        if any(each["ckr"] == CKR_SIGNATURE_INVALID for each in outcomes(raw)):
            kept = [*raw]
            try:
                attempt("der", der_wrap_eddsa_public_key(point), der)
            except pytest.skip.Exception:
                return  # The module takes no key in this form.
            except BaseException:
                kept = [*raw, *der]
                raise
            if any((each["oracle"] or {}).get("comparison") == "match" for each in outcomes(der)):
                kept = der
    finally:
        for name, record in kept:
            obs.record_property(name, record)


@pytest.mark.parametrize("vector_id", _PSS_IDS)
@pytest.mark.parametrize("form", ("provider_message", "host_digest"))
def test_rsa_pss_verify_public_signature(
    disposable_objects: OwnedObjects,
    record_property: RecordProperty,
    vector_id: str,
    form: Literal["provider_message", "host_digest"],
) -> None:
    s = disposable_objects.session
    row = public_vector_or_skip(
        lambda: public_vector(vector_id),
        record_property,
        "C_Verify",
        CKM_RSA_PKCS_PSS if form == "host_digest" else None,
    )
    hash_mech, combined, _ = _PSS_MECHANISMS[row["digest_name"]]
    _, _, mgf = _PSS_MECHANISMS[row["mgf_hash"]]
    mech = CKM_RSA_PKCS_PSS if form == "host_digest" else combined
    message = bytes.fromhex(row["message_hex"])
    data = hashlib.new(row["digest_name"], message).digest() if form == "host_digest" else message
    signature = bytes.fromhex(row["signature_hex"])
    packed = mech_pss(mech, hash_mech=hash_mech, mgf=mgf, salt_len=row["salt_length"])
    obs = CryptoObservation(
        operation="C_Verify",
        mechanism=mech,
        parameters={
            "check_method": "known_answer",
            "key_bits": row["key_bits"],
            "key_usage": "verify",
            "message_length": len(data),
            "signature_length": len(signature),
            "digest_name": row["digest_name"],
            "mgf_hash": row["mgf_hash"],
            "salt_length": row["salt_length"],
            "input_form": form,
        },
        oracle_id=f"fixed-positive-{vector_id}",
        import_key_encoding="rsa-public-integers",
        record_property=record_property,
    )
    verify_positive(
        disposable_objects,
        obs,
        lambda: import_rsa_public_key(
            s.raw,
            s.sh,
            n=bytes.fromhex(row["n_hex"]),
            e=bytes.fromhex(row["e_hex"]),
            attrs=_VERIFY_USAGE,
        ),
        packed,
        data,
        signature,
    )


@pytest.mark.parametrize("vector_id", _ECDSA_IDS)
@pytest.mark.parametrize("form", ("provider_message", "host_digest"))
def test_ecdsa_verify_public_signature(
    disposable_objects: OwnedObjects,
    record_property: RecordProperty,
    vector_id: str,
    form: Literal["provider_message", "host_digest"],
) -> None:
    s = disposable_objects.session
    row = public_vector_or_skip(
        lambda: public_vector(vector_id),
        record_property,
        "C_Verify",
        CKM_ECDSA if form == "host_digest" else None,
    )
    digest = row["digest_name"]
    mech = CKM_ECDSA if form == "host_digest" else _ECDSA_MECHANISMS[digest]
    curve: str = row["curve"]
    message = bytes.fromhex(row["message_hex"])
    data = hashlib.new(digest, message).digest() if form == "host_digest" else message
    signature = bytes.fromhex(row["signature_hex"])
    point = der_wrap_eddsa_public_key(bytes.fromhex(row["public_hex"]))
    obs = CryptoObservation(
        operation="C_Verify",
        mechanism=mech,
        parameters={
            "check_method": "known_answer",
            "key_bits": int(curve[2:]),
            "key_usage": "verify",
            "message_length": len(data),
            "signature_length": len(signature),
            "curve": curve,
            "point_encoding": "der",
            "digest_name": digest,
            "input_form": form,
        },
        oracle_id=f"fixed-positive-{vector_id}",
        import_key_encoding="ec-public-point-oid",
        record_property=record_property,
    )
    verify_positive(
        disposable_objects,
        obs,
        lambda: import_ec_public_key(
            s.raw,
            s.sh,
            ec_params=_OID[curve],
            ec_point=point,
            key_type=int(CKK_EC),
            attrs=_VERIFY_USAGE,
        ),
        mech_simple(mech),
        data,
        signature,
    )


@pytest.mark.parametrize("vector_id", ("ed25519", "ed448"))
@pytest.mark.parametrize("point_encoding", ("raw", "der"))
@pytest.mark.parametrize("mechanism_parameters", ("null", "explicit"))
def test_eddsa_verify_public_signature(
    disposable_objects: OwnedObjects,
    record_property: RecordProperty,
    vector_id: str,
    point_encoding: Literal["raw", "der"],
    mechanism_parameters: Literal["null", "explicit"],
) -> None:
    s = disposable_objects.session
    row = public_vector_or_skip(
        lambda: public_vector(vector_id), record_property, "C_Verify", CKM_EDDSA
    )
    data = bytes.fromhex(row["message_hex"])
    signature = bytes.fromhex(row["signature_hex"])
    point = bytes.fromhex(row["public_hex"])
    if point_encoding == "der":
        point = der_wrap_eddsa_public_key(point)
    curve: str = row["curve"]
    obs = CryptoObservation(
        operation="C_Verify",
        mechanism=CKM_EDDSA,
        parameters={
            "check_method": "known_answer",
            "key_bits": 255 if curve == "Ed25519" else 448,
            "key_usage": "verify",
            "message_length": len(data),
            "signature_length": len(signature),
            "curve": curve,
            "point_encoding": point_encoding,
            "context_length": 0,
            "mechanism_parameters": mechanism_parameters,
            "input_form": "provider_message",
        },
        oracle_id=f"fixed-positive-{vector_id}",
        import_key_encoding="edwards-public-point-oid",
        record_property=record_property,
    )
    verify_positive(
        disposable_objects,
        obs,
        lambda: import_ec_public_key(
            s.raw,
            s.sh,
            ec_params=_OID[curve],
            ec_point=point,
            key_type=int(CKK_EC_EDWARDS),
            attrs=_VERIFY_USAGE,
        ),
        mech_simple(CKM_EDDSA) if mechanism_parameters == "null" else mech_eddsa(CKM_EDDSA),
        data,
        signature,
    )


@pytest.mark.parametrize("vector_id", _RFC8032_VERIFY_IDS)
def test_eddsa_verify_rfc8032_public_signature(
    disposable_objects: OwnedObjects, record_property: RecordProperty, vector_id: str
) -> None:
    """Verify the published original message with explicit RFC 8032 parameters."""
    s = disposable_objects.session
    row = public_vector_or_skip(
        lambda: public_vector(vector_id), record_property, "C_Verify", CKM_EDDSA
    )
    curve: str = row["curve"]
    instance: str = row["instance"]
    prehash = instance.endswith("ph")
    context = bytes.fromhex(row["context_hex"])
    data = bytes.fromhex(row["message_hex"])
    signature = bytes.fromhex(row["signature_hex"])
    point = bytes.fromhex(row["public_hex"])
    obs = CryptoObservation(
        operation="C_Verify",
        mechanism=CKM_EDDSA,
        parameters={
            "check_method": "known_answer",
            "key_bits": 255 if curve == "Ed25519" else 448,
            "key_usage": "verify",
            "message_length": len(data),
            "signature_length": len(signature),
            "curve": curve,
            "key_encoding": "edwards-public-point-curve-name",
            "point_encoding": "raw",
            "context_length": len(context),
            # Public fixture identity keeps same-length contexts distinct.
            "fixture": f"rfc8032-{vector_id}",
            "parameter_set": instance,
            "mechanism_parameters": "explicit",
            "input_form": "provider_message",
            **({"digest_name": "sha512" if curve == "Ed25519" else "shake256"} if prehash else {}),
        },
        oracle_id=f"fixed-positive-rfc8032-{vector_id}",
        import_key_encoding="edwards-public-point-curve-name",
        record_property=record_property,
    )
    obs.no_operation_if_unadvertised(s)
    obs.require_functions(s, "C_CreateObject", "C_DestroyObject", "C_VerifyInit", "C_Verify")
    with_either_point(
        obs,
        lambda value: import_ec_public_key(
            s.raw,
            s.sh,
            ec_params=_EDWARDS_CURVE_NAME[curve],
            ec_point=value,
            key_type=int(CKK_EC_EDWARDS),
            attrs=_VERIFY_USAGE,
        ),
        point,
        lambda form, create: verify_positive(
            disposable_objects,
            form,
            create,
            mech_eddsa(CKM_EDDSA, context_data=context or None, prehash=prehash),
            data,
            signature,
        ),
    )


@pytest.mark.parametrize("form", ("provider_message", "host_digest"))
def test_dsa_verify_rfc6979_public_signature(
    disposable_objects: OwnedObjects,
    record_property: RecordProperty,
    form: Literal["provider_message", "host_digest"],
) -> None:
    """Compare one legacy DSA fixture with and without provider hashing."""
    s = disposable_objects.session
    mech = ck.CKM_DSA if form == "host_digest" else ck.CKM_DSA_SHA1
    row = public_vector_or_skip(
        lambda: public_vector("dsa1024-rfc6979-sha1-sample"), record_property, "C_Verify", mech
    )
    message = bytes.fromhex(row["message_hex"])
    data = bytes.fromhex(row["digest_hex"]) if form == "host_digest" else message
    signature = bytes.fromhex(row["signature_hex"])
    obs = CryptoObservation(
        operation="C_Verify",
        mechanism=mech,
        parameters={
            "check_method": "known_answer",
            "key_bits": 1024,
            "key_type": "CKK_DSA",
            "key_usage": "verify",
            "message_length": len(message),
            "input_length": len(data),
            "signature_length": len(signature),
            "digest_name": "sha1",
            "input_form": form,
            "parameter_set": "L1024-N160",
            "mechanism_parameters": "null",
        },
        oracle_id="rfc6979-a21-positive-dsa1024-sha1-sample",
        import_key_encoding="dsa-public-integers",
        record_property=record_property,
    )
    obs.no_operation_if_unadvertised(s)
    obs.require_functions(s, "C_CreateObject", "C_DestroyObject", "C_VerifyInit", "C_Verify")
    verify_positive(
        disposable_objects,
        obs,
        lambda: create_object(
            s.raw,
            s.sh,
            {
                **{int(kind): value for kind, value in _VERIFY_USAGE.items()},
                ck.CKA_CLASS: ck.CKO_PUBLIC_KEY,
                ck.CKA_KEY_TYPE: ck.CKK_DSA,
                ck.CKA_PRIME: bytes.fromhex(row["p_hex"]),
                ck.CKA_SUBPRIME: bytes.fromhex(row["q_hex"]),
                ck.CKA_BASE: bytes.fromhex(row["g_hex"]),
                ck.CKA_VALUE: bytes.fromhex(row["y_hex"]),
            },
        ),
        mech_simple(mech),
        data,
        signature,
    )


@pytest.mark.parametrize("vector_id", _MLDSA_IDS)
def test_mldsa_verify_public_signature(
    disposable_objects: OwnedObjects, record_property: RecordProperty, vector_id: str
) -> None:
    s = disposable_objects.session
    row = public_vector_or_skip(
        lambda: public_vector(vector_id), record_property, "C_Verify", CKM_ML_DSA
    )
    data = bytes.fromhex(row["message_hex"])
    signature = bytes.fromhex(row["signature_hex"])
    context = bytes.fromhex(row["context_hex"])
    parameter_set: str = row["parameter_set"]
    obs = CryptoObservation(
        operation="C_Verify",
        mechanism=CKM_ML_DSA,
        parameters={
            "check_method": "known_answer",
            "key_usage": "verify",
            "message_length": len(data),
            "signature_length": len(signature),
            "parameter_set": parameter_set,
            "context_length": len(context),
            "mechanism_parameters": "explicit" if context else "null",
            "input_form": "provider_message",
        },
        oracle_id=f"fixed-positive-{vector_id}",
        import_key_encoding="mldsa-public-value",
        record_property=record_property,
    )
    verify_positive(
        disposable_objects,
        obs,
        lambda: import_pqc_public_key(
            s.raw,
            s.sh,
            key_type=int(CKK_ML_DSA),
            value=bytes.fromhex(row["public_hex"]),
            parameter_set=int(_MLDSA_SETS[parameter_set]),
            attrs=_VERIFY_USAGE,
        ),
        mech_sign_context(CKM_ML_DSA, context=context) if context else mech_simple(CKM_ML_DSA),
        data,
        signature,
    )
