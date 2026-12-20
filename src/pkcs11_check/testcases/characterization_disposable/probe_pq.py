"""Standard post-quantum workflows on case-owned, nonpersistent objects."""

from __future__ import annotations

import hashlib
import hmac
from ctypes import byref, c_ubyte
from dataclasses import dataclass

import pytest

from pkcs11_check.raw import types_std as ck
from pkcs11_check.raw.pack import PackedMechanism, mech_simple, template
from pkcs11_check.raw.pack_mechanisms import mech_hash_sign_context, mech_sign_context
from pkcs11_check.raw.recipes import (
    _cancel_operation,
    decapsulate_key,
    gen_keypair,
    pack_attrs,
    sign_single,
    to_ubyte_buf,
)
from pkcs11_check.raw.rv import CkrAssertionError
from pkcs11_check.testcases.characterization._measure import (
    PublicFields,
    RecordProperty,
    unexpected_return,
)
from pkcs11_check.testcases.characterization_disposable._crypto import (
    CryptoObservation,
    OwnedObjects,
)
from pkcs11_check.testcases.characterization_disposable._crypto import (
    disposable_objects as disposable_objects,
)

MESSAGE = b"pkcs11-check positive post-quantum public operation v1"
_CONTEXT = b"pkcs11-check"
_SESSION = {ck.CKA_TOKEN: False, ck.CKA_PRIVATE: False}
_PRIVATE = {**_SESSION, ck.CKA_SENSITIVE: True, ck.CKA_EXTRACTABLE: False}
_SHARED_HMAC_KEY = {
    **_PRIVATE,
    ck.CKA_CLASS: ck.CKO_SECRET_KEY,
    ck.CKA_KEY_TYPE: ck.CKK_GENERIC_SECRET,
    ck.CKA_VALUE_LEN: 32,
    ck.CKA_SIGN: True,
}
_KEM_EFFECT = "same-provider-mlkem-hmac-roundtrip"
# FIPS 203, Table 3: ciphertext widths, not provider-reported allocations.
_KEM = {
    "ML-KEM-512": (int(ck.CKP_ML_KEM_512), 768),
    "ML-KEM-768": (int(ck.CKP_ML_KEM_768), 1088),
    "ML-KEM-1024": (int(ck.CKP_ML_KEM_1024), 1568),
}


@dataclass(frozen=True)
class SignatureSet:
    """One named standardized key set and its signature width."""

    key_type: ck.CKK
    parameter: int
    generator: ck.CKM
    pure: ck.CKM
    prehash: ck.CKM
    width: int


_SIGNATURES = {
    "ML-DSA-44": SignatureSet(
        ck.CKK_ML_DSA,
        int(ck.CKP_ML_DSA_44),
        ck.CKM_ML_DSA_KEY_PAIR_GEN,
        ck.CKM_ML_DSA,
        ck.CKM_HASH_ML_DSA,
        2420,
    ),
    "ML-DSA-65": SignatureSet(
        ck.CKK_ML_DSA,
        int(ck.CKP_ML_DSA_65),
        ck.CKM_ML_DSA_KEY_PAIR_GEN,
        ck.CKM_ML_DSA,
        ck.CKM_HASH_ML_DSA,
        3309,
    ),
    "ML-DSA-87": SignatureSet(
        ck.CKK_ML_DSA,
        int(ck.CKP_ML_DSA_87),
        ck.CKM_ML_DSA_KEY_PAIR_GEN,
        ck.CKM_ML_DSA,
        ck.CKM_HASH_ML_DSA,
        4627,
    ),
    "SLH-DSA-SHA2-128s": SignatureSet(
        ck.CKK_SLH_DSA,
        int(ck.CKP_SLH_DSA_SHA2_128S),
        ck.CKM_SLH_DSA_KEY_PAIR_GEN,
        ck.CKM_SLH_DSA,
        ck.CKM_HASH_SLH_DSA,
        7856,
    ),
    "SLH-DSA-SHAKE-128s": SignatureSet(
        ck.CKK_SLH_DSA,
        int(ck.CKP_SLH_DSA_SHAKE_128S),
        ck.CKM_SLH_DSA_KEY_PAIR_GEN,
        ck.CKM_SLH_DSA,
        ck.CKM_HASH_SLH_DSA,
        7856,
    ),
}
_NAMED_HASHES = (
    "sha224",
    "sha256",
    "sha384",
    "sha512",
    "sha3_224",
    "sha3_256",
    "sha3_384",
    "sha3_512",
    "shake128",
    "shake256",
)


def _require(objects: OwnedObjects, obs: CryptoObservation, *functions: str) -> None:
    obs.no_operation_if_unadvertised(objects.session)
    obs.require_functions(objects.session, "C_GetMechanismInfo", *functions, check_flag=True)


def _generate(
    objects: OwnedObjects,
    obs: CryptoObservation,
    parameter: int,
    public_usage: ck.CKA,
    private_usage: ck.CKA,
) -> tuple[int, int] | None:
    s = objects.session
    _require(objects, obs, "C_GenerateKeyPair", "C_DestroyObject")
    try:
        pair = objects.add_pair(
            lambda: gen_keypair(
                s.raw,
                s.sh,
                int(obs.mechanism),
                [],
                [],
                {**_SESSION, ck.CKA_PARAMETER_SET: parameter, public_usage: True},
                {**_PRIVATE, private_usage: True},
            )
        )
    except CkrAssertionError as exc:
        if not obs.refusal_if_measured(int(exc.rv), "C_GenerateKeyPair"):
            raise
        return None
    # Generation succeeded; do not make a predecessor receipt depend on later use.
    obs.complete(comparison="not_applicable")
    return pair


def _encapsulate(
    objects: OwnedObjects, obs: CryptoObservation, public: int, width: int
) -> tuple[int, bytes] | None:
    s = objects.session
    packed = mech_simple(ck.CKM_ML_KEM)
    attrs = template(*pack_attrs(_SHARED_HMAC_KEY))
    data = (c_ubyte * width)()
    size = ck.CK_ULONG(width)
    handle = ck.CK_OBJECT_HANDLE(0)
    # A size query can itself create a key. The standardized fixed ciphertext
    # width lets us make a single call, with no first output object to lose.
    rv = int(
        s.raw.C_EncapsulateKey(
            s.sh, packed.byref(), public, attrs.ptr, attrs.count, data, byref(size), byref(handle)
        )
    )
    facts: PublicFields = {"returned_length": size.value}
    if rv != ck.CKR_OK:
        if not obs.refusal_if_measured(rv, "C_EncapsulateKey", facts=facts):
            raise unexpected_return("C_EncapsulateKey", rv)
        return None
    obs.complete(comparison="not_applicable" if size.value == width else "mismatch", facts=facts)
    # Adopt only an output handle returned on success, even if the public width
    # is wrong. Never pass an unexpected ciphertext length into decapsulation.
    owned = objects.add(lambda: int(handle.value))
    return (owned, bytes(data)) if size.value == width else None


def _decapsulate(
    objects: OwnedObjects, obs: CryptoObservation, private: int, ciphertext: bytes
) -> int | None:
    s = objects.session
    try:
        key = objects.add(
            lambda: decapsulate_key(
                s.raw,
                s.sh,
                private,
                ck.CKM_ML_KEM,
                ciphertext,
                attrs=_SHARED_HMAC_KEY,
            )
        )
    except CkrAssertionError as exc:
        if not obs.refusal_if_measured(int(exc.rv), "C_DecapsulateKey"):
            raise
        return None
    obs.complete(comparison="not_applicable")
    return key


def _sign(
    objects: OwnedObjects,
    obs: CryptoObservation,
    key: int,
    packed: PackedMechanism,
    data: bytes,
    width: int,
) -> bytes | None:
    s = objects.session
    try:
        return sign_single(
            s.raw,
            s.sh,
            key,
            obs.mechanism,
            data,
            mech_param=packed,
            output_size_hint=width,
        )
    except CkrAssertionError as exc:
        if not obs.refusal_if_measured(int(exc.rv), exc.operation or "C_Sign"):
            raise
        return None


def _hmac_obs(
    record_property: RecordProperty,
    parameter_set: str,
    role: str,
    *,
    oracle: str = _KEM_EFFECT,
) -> CryptoObservation:
    return CryptoObservation(
        "C_Sign",
        ck.CKM_SHA256_HMAC,
        {
            "parameter_set": parameter_set,
            "key_usage": role,
            "key_type": "CKK_GENERIC_SECRET",
            "message_length": len(MESSAGE),
            "output_capacity": 32,
            "effect": "mlkem-shared-key-use",
        },
        oracle,
        record_property,
    )


def _hmac(
    objects: OwnedObjects,
    obs: CryptoObservation,
    key: int,
    expected: bytes | None = None,
) -> bytes | None:
    result = _sign(objects, obs, key, mech_simple(obs.mechanism), MESSAGE, 32)
    if result is None:
        return None
    facts: PublicFields = {"returned_length": len(result)}
    if len(result) != 32:
        obs.complete(comparison="mismatch", facts=facts)
        return None
    if expected is None:
        obs.complete(comparison="not_applicable", facts=facts)
    else:
        obs.complete(
            comparison="match" if hmac.compare_digest(expected, result) else "mismatch", facts=facts
        )
    return result


def _kem_gen_obs(record: RecordProperty, parameter_set: str) -> CryptoObservation:
    return CryptoObservation(
        "C_GenerateKeyPair",
        ck.CKM_ML_KEM_KEY_PAIR_GEN,
        {
            "parameter_set": parameter_set,
            "key_type": "CKK_ML_KEM",
            "key_usage": "encapsulate-decapsulate",
        },
        "owned-mlkem-keypair",
        record,
    )


def _encap_obs(
    record: RecordProperty,
    parameter_set: str,
    width: int,
    key_encoding: str,
) -> CryptoObservation:
    return CryptoObservation(
        "C_EncapsulateKey",
        ck.CKM_ML_KEM,
        {
            "parameter_set": parameter_set,
            "key_type": "CKK_ML_KEM",
            "output_capacity": width,
            "output_buffer": "single_known_capacity",
            "key_encoding": key_encoding,
        },
        "mlkem-ciphertext-width",
        record,
    )


def _decap_obs(
    record: RecordProperty,
    parameter_set: str,
    width: int,
    input_form: str,
) -> CryptoObservation:
    return CryptoObservation(
        "C_DecapsulateKey",
        ck.CKM_ML_KEM,
        {
            "parameter_set": parameter_set,
            "key_type": "CKK_ML_KEM",
            "input_length": width,
            "input_form": input_form,
        },
        "owned-mlkem-decapsulated-key",
        record,
    )


@pytest.mark.parametrize("parameter_set", tuple(_KEM))
def test_mlkem_owned_workflow(
    disposable_objects: OwnedObjects,
    record_property: RecordProperty,
    parameter_set: str,
) -> None:
    """Generate, encapsulate, decapsulate and use both outputs without secret readback."""
    parameter, width = _KEM[parameter_set]
    enc = _encap_obs(record_property, parameter_set, width, "provider-generated-key")
    dec = _decap_obs(record_property, parameter_set, width, "previous-encapsulation-output")
    lhs = _hmac_obs(record_property, parameter_set, "encapsulated")
    rhs = _hmac_obs(record_property, parameter_set, "decapsulated")
    # Check the whole planned pipeline before creating objects. Standalone
    # generation and encapsulation below still measure the available stages
    # when a later pipeline prerequisite is missing.
    _require(disposable_objects, enc, "C_EncapsulateKey")
    _require(disposable_objects, dec, "C_DecapsulateKey")
    _require(disposable_objects, lhs, "C_SignInit", "C_Sign")
    pair = _generate(
        disposable_objects,
        _kem_gen_obs(record_property, parameter_set),
        parameter,
        ck.CKA_ENCAPSULATE,
        ck.CKA_DECAPSULATE,
    )
    if pair is None:
        return
    encapsulated = _encapsulate(disposable_objects, enc, pair[0], width)
    if encapsulated is None:
        return
    encap_key, ciphertext = encapsulated
    decap_key = _decapsulate(disposable_objects, dec, pair[1], ciphertext)
    if decap_key is None:
        return
    left = _hmac(disposable_objects, lhs, encap_key)
    if left is not None:
        _hmac(disposable_objects, rhs, decap_key, left)


@pytest.mark.parametrize("parameter_set", tuple(_KEM))
def test_mlkem_owned_generation(
    disposable_objects: OwnedObjects,
    record_property: RecordProperty,
    parameter_set: str,
) -> None:
    """A missing companion operation cannot hide generation on its own."""
    parameter, _ = _KEM[parameter_set]
    _generate(
        disposable_objects,
        _kem_gen_obs(record_property, parameter_set),
        parameter,
        ck.CKA_ENCAPSULATE,
        ck.CKA_DECAPSULATE,
    )


@pytest.mark.parametrize("parameter_set", tuple(_KEM))
def test_mlkem_owned_encapsulation(
    disposable_objects: OwnedObjects,
    record_property: RecordProperty,
    parameter_set: str,
) -> None:
    """Report the returned shape without requiring decapsulation or HMAC."""
    parameter, width = _KEM[parameter_set]
    enc = _encap_obs(record_property, parameter_set, width, "provider-generated-key")
    _require(disposable_objects, enc, "C_EncapsulateKey")
    pair = _generate(
        disposable_objects,
        _kem_gen_obs(record_property, parameter_set),
        parameter,
        ck.CKA_ENCAPSULATE,
        ck.CKA_DECAPSULATE,
    )
    if pair is not None:
        _encapsulate(disposable_objects, enc, pair[0], width)


def _signature_input(
    recipe: SignatureSet,
    form: str,
) -> tuple[ck.CKM, bytes, PackedMechanism, PublicFields]:
    if form == "external-sha256":
        digest = hashlib.sha256(MESSAGE).digest()
        return (
            recipe.prehash,
            digest,
            mech_hash_sign_context(recipe.prehash, ck.CKM_SHA256, context=_CONTEXT),
            {"input_form": "host_digest", "digest_name": "sha256"},
        )
    if form == "pure":
        mechanism = recipe.pure
        facts: PublicFields = {"input_form": "provider_message"}
    else:
        digest_name = form.removeprefix("named-")
        mechanism = getattr(ck, f"{recipe.prehash}_{digest_name.upper()}")
        facts = {"input_form": "provider_message", "digest_name": digest_name}
    return mechanism, MESSAGE, mech_sign_context(mechanism, context=_CONTEXT), facts


def _verify(
    objects: OwnedObjects,
    obs: CryptoObservation,
    key: int,
    packed: PackedMechanism,
    data: bytes,
    signature: bytes,
) -> None:
    s = objects.session
    rv = int(s.raw.C_VerifyInit(s.sh, packed.byref(), key))
    if rv != ck.CKR_OK:
        if not obs.refusal_if_measured(rv, "C_VerifyInit"):
            raise unexpected_return("C_VerifyInit", rv)
        return
    rv = int(
        s.raw.C_Verify(s.sh, to_ubyte_buf(data), len(data), to_ubyte_buf(signature), len(signature))
    )
    if rv == ck.CKR_OK:
        obs.complete(comparison="match")
    elif rv in (ck.CKR_SIGNATURE_INVALID, ck.CKR_SIGNATURE_LEN_RANGE):
        obs.refusal_if_measured(
            rv,
            "C_Verify",
            extra_rejections=(int(ck.CKR_SIGNATURE_INVALID), int(ck.CKR_SIGNATURE_LEN_RANGE)),
        )
    else:
        _cancel_operation(s.raw, s.sh, int(ck.CKF_VERIFY))
        if not obs.refusal_if_measured(rv, "C_Verify"):
            raise unexpected_return("C_Verify", rv)


@pytest.mark.parametrize("parameter_set", tuple(_SIGNATURES))
@pytest.mark.parametrize(
    "form", ("pure", "external-sha256", *(f"named-{n}" for n in _NAMED_HASHES))
)
def test_pq_generated_signature(
    disposable_objects: OwnedObjects,
    record_property: RecordProperty,
    parameter_set: str,
    form: str,
) -> None:
    """Check returned signature with its fresh provider key; this is a round trip."""
    recipe = _SIGNATURES[parameter_set]
    mechanism, data, packed, input_facts = _signature_input(recipe, form)
    base: PublicFields = {"parameter_set": parameter_set, "key_type": str(recipe.key_type)}
    params: PublicFields = {
        **base,
        **input_facts,
        "signature_length": recipe.width,
        "message_length": len(MESSAGE),
        "input_length": len(data),
        "context_length": len(_CONTEXT),
        "mechanism_parameters": "explicit",
    }
    sign = CryptoObservation(
        "C_Sign",
        mechanism,
        {**params, "key_usage": "sign", "output_buffer": "single_known_capacity"},
        "pq-signature-width",
        record_property,
    )
    verify = CryptoObservation(
        "C_Verify",
        mechanism,
        {**params, "key_usage": "verify"},
        "same-provider-pq-signature-roundtrip",
        record_property,
    )
    _require(disposable_objects, sign, "C_SignInit", "C_Sign")
    _require(disposable_objects, verify, "C_VerifyInit", "C_Verify")
    pair = _generate(
        disposable_objects,
        CryptoObservation(
            "C_GenerateKeyPair",
            recipe.generator,
            {**base, "key_usage": "sign-verify"},
            "owned-pq-signature-keypair",
            record_property,
        ),
        recipe.parameter,
        ck.CKA_VERIFY,
        ck.CKA_SIGN,
    )
    if pair is None:
        return
    signature = _sign(disposable_objects, sign, pair[1], packed, data, recipe.width)
    if signature is None:
        return
    sign.complete(
        comparison="not_applicable" if len(signature) == recipe.width else "mismatch",
        facts={"returned_length": len(signature)},
    )
    if len(signature) != recipe.width:
        return
    # Pack independently, since the signing call may have modified its arguments.
    _, _, verify_params, _ = _signature_input(recipe, form)
    _verify(
        disposable_objects,
        verify,
        pair[0],
        verify_params,
        data,
        signature,
    )
