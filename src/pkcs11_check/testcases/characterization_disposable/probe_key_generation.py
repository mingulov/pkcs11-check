"""Standard generated session keys: separate producer, readback and use evidence."""

import hashlib
from collections.abc import Mapping
from ctypes import byref
from dataclasses import dataclass
from typing import Literal

import pytest

from pkcs11_check.raw import types_std as ck
from pkcs11_check.raw.ec import encode_named_curve_parameters
from pkcs11_check.raw.pack import PackedMechanism, mech_bytes, mech_simple, template
from pkcs11_check.raw.pack_mechanisms import (
    mech_chacha20,
    mech_eddsa,
    mech_hkdf,
    mech_pbkdf2,
    mech_salsa20,
)
from pkcs11_check.raw.recipes import (
    _cancel_operation,
    decrypt_single,
    derive_key,
    encrypt_single,
    gen_keypair,
    pack_attrs,
    sign_single,
    to_ubyte_buf,
)
from pkcs11_check.raw.rv import CkrAssertionError
from pkcs11_check.testcases._dsa_fixture import DSA_2048_G, DSA_2048_P, DSA_2048_Q
from pkcs11_check.testcases.characterization._inventory import read_metadata
from pkcs11_check.testcases.characterization._measure import (
    Comparison,
    PublicFields,
    RecordProperty,
    emit,
    fail_measurement,
    unexpected_return,
)
from pkcs11_check.testcases.characterization_disposable._attribute_observation import (
    clean_refusal_ckr,
    describe_delivery_failure,
)
from pkcs11_check.testcases.characterization_disposable._crypto import (
    CryptoObservation,
    OwnedObjects,
)
from pkcs11_check.testcases.characterization_disposable._crypto import (
    disposable_objects as disposable_objects,  # pytest fixture
)
from pkcs11_check.testcases.characterization_disposable._key_effect import (
    measure_produced_aes_effect,
)
from pkcs11_check.testcases.characterization_disposable._session_guard import (
    pbkdf2_params2_available,
)
from pkcs11_check.testcases.characterization_disposable.probe_key_workflows import (
    _AES_EFFECT,
    _OWNED,
    _read_profile_public_metadata,
)

_MESSAGE = bytes(range(32))
_MAC_REFUSALS = (int(ck.CKR_SIGNATURE_INVALID), int(ck.CKR_SIGNATURE_LEN_RANGE))
_ATTRIBUTE_REFUSALS = (int(ck.CKR_ATTRIBUTE_TYPE_INVALID), int(ck.CKR_ATTRIBUTE_SENSITIVE))


@dataclass(frozen=True)
class Recipe:
    generator: ck.CKM
    key_type: ck.CKK
    key_bytes: int
    operation_mechanism: ck.CKM
    use: Literal["cipher", "mac", "hkdf"]
    fixed_length: bool = False
    tag_bytes: int = 0


_RECIPES = {
    "aes": Recipe(ck.CKM_AES_KEY_GEN, ck.CKK_AES, 16, ck.CKM_AES_ECB, "cipher"),
    "aes-xts": Recipe(ck.CKM_AES_XTS_KEY_GEN, ck.CKK_AES_XTS, 32, ck.CKM_AES_XTS, "cipher"),
    "des": Recipe(ck.CKM_DES_KEY_GEN, ck.CKK_DES, 8, ck.CKM_DES_ECB, "cipher", True),
    "des2": Recipe(ck.CKM_DES2_KEY_GEN, ck.CKK_DES2, 16, ck.CKM_DES3_ECB, "cipher", True),
    "des3": Recipe(ck.CKM_DES3_KEY_GEN, ck.CKK_DES3, 24, ck.CKM_DES3_ECB, "cipher", True),
    "camellia": Recipe(ck.CKM_CAMELLIA_KEY_GEN, ck.CKK_CAMELLIA, 16, ck.CKM_CAMELLIA_ECB, "cipher"),
    "aria": Recipe(ck.CKM_ARIA_KEY_GEN, ck.CKK_ARIA, 16, ck.CKM_ARIA_ECB, "cipher"),
    "chacha20": Recipe(
        ck.CKM_CHACHA20_KEY_GEN, ck.CKK_CHACHA20, 32, ck.CKM_CHACHA20, "cipher", True
    ),
    "salsa20": Recipe(ck.CKM_SALSA20_KEY_GEN, ck.CKK_SALSA20, 32, ck.CKM_SALSA20, "cipher", True),
    "seed": Recipe(ck.CKM_SEED_KEY_GEN, ck.CKK_SEED, 16, ck.CKM_SEED_ECB, "cipher", True),
    "poly1305": Recipe(
        ck.CKM_POLY1305_KEY_GEN, ck.CKK_POLY1305, 32, ck.CKM_POLY1305, "mac", True, tag_bytes=16
    ),
    "generic": Recipe(
        ck.CKM_GENERIC_SECRET_KEY_GEN,
        ck.CKK_GENERIC_SECRET,
        32,
        ck.CKM_SHA256_HMAC,
        "mac",
        tag_bytes=32,
    ),
    "hkdf": Recipe(ck.CKM_HKDF_KEY_GEN, ck.CKK_HKDF, 32, ck.CKM_HKDF_DERIVE, "hkdf"),
}
for _name, _family, _width in (
    ("sha1", "SHA_1", 20),
    ("sha224", "SHA224", 28),
    ("sha256", "SHA256", 32),
    ("sha384", "SHA384", 48),
    ("sha512", "SHA512", 64),
    ("sha512-224", "SHA512_224", 28),
    ("sha512-256", "SHA512_256", 32),
    ("sha3-224", "SHA3_224", 28),
    ("sha3-256", "SHA3_256", 32),
    ("sha3-384", "SHA3_384", 48),
    ("sha3-512", "SHA3_512", 64),
    ("blake2b-160", "BLAKE2B_160", 20),
    ("blake2b-256", "BLAKE2B_256", 32),
    ("blake2b-384", "BLAKE2B_384", 48),
    ("blake2b-512", "BLAKE2B_512", 64),
):
    _RECIPES[_name] = Recipe(
        getattr(ck, f"CKM_{_family}_KEY_GEN"),
        getattr(ck, f"CKK_{_family}_HMAC"),
        _width,
        getattr(ck, f"CKM_{_family}_HMAC"),
        "mac",
        tag_bytes=_width,
    )


def _generate(objects: OwnedObjects, obs: CryptoObservation, recipe: Recipe) -> int | None:
    attrs = {**_OWNED, ck.CKA_CLASS: ck.CKO_SECRET_KEY, ck.CKA_KEY_TYPE: recipe.key_type}
    if not recipe.fixed_length:
        attrs[ck.CKA_VALUE_LEN] = recipe.key_bytes
    if recipe.use == "cipher":
        attrs.update({ck.CKA_ENCRYPT: True, ck.CKA_DECRYPT: True})
    elif recipe.use == "mac":
        attrs.update({ck.CKA_SIGN: True, ck.CKA_VERIFY: True})
    else:
        attrs[ck.CKA_DERIVE] = True
    return _generate_owned(objects, obs, attrs, mech_simple(recipe.generator))


def _generate_owned(
    objects: OwnedObjects,
    obs: CryptoObservation,
    attrs: Mapping[ck.CKA, int | bool | bytes],
    mechanism: PackedMechanism,
) -> int | None:
    s = objects.session
    obs.no_operation_if_unadvertised(s)
    obs.require_functions(
        s, "C_GetMechanismInfo", "C_GenerateKey", "C_DestroyObject", check_flag=True
    )
    tpl = template(*pack_attrs(attrs))
    out = ck.CK_OBJECT_HANDLE(0)
    rv = int(s.raw.C_GenerateKey(s.sh, mechanism.byref(), tpl.ptr, tpl.count, byref(out)))
    if rv != ck.CKR_OK:
        if not obs.refusal_if_measured(rv, "C_GenerateKey"):
            raise unexpected_return("C_GenerateKey", rv)
        return None
    return objects.add(lambda: int(out.value))


def _metadata(
    objects: OwnedObjects, obs: CryptoObservation, key: int, key_type: ck.CKK, key_bytes: int
) -> None:
    s = objects.session
    if "C_GetAttributeValue" not in s.raw.available_function_names():
        return
    requested = (ck.CKA_KEY_TYPE, ck.CKA_VALUE_LEN)
    context = {k: v for k, v in obs.context("C_GetAttributeValue").items() if k != "advertised"}
    observed: PublicFields = {}
    comparison: Comparison = "not_applicable"
    rv = int(ck.CKR_OK)
    try:
        delivered, missing = _read_profile_public_metadata(
            s, key, requested, label="generated session key public metadata"
        )
    except CkrAssertionError as exc:
        rv = int(exc.rv)
    else:
        kind, size = delivered.get(ck.CKA_KEY_TYPE), delivered.get(ck.CKA_VALUE_LEN)
        if type(kind) is int and 0 <= kind < 2**64:
            observed["observed_key_type"] = kind
        if type(size) is int and 0 <= size <= (2**64 - 1) // 8:
            observed["observed_key_bits"] = 8 * size
        if len(observed) == 2:
            comparison = "match" if (kind == int(key_type) and size == key_bytes) else "mismatch"
        else:
            clean = clean_refusal_ckr(missing)
            if clean is not None:
                rv = clean
            elif any(refusal is not None for _, refusal, _, _ in missing):
                detail = describe_delivery_failure(missing)
                raise RuntimeError(f"Unproved generated-key metadata delivery ({detail})")
    if rv not in (int(ck.CKR_OK), *_ATTRIBUTE_REFUSALS):
        fail_measurement(obs.record_property, "C_GetAttributeValue", rv)
    emit(
        obs.record_property,
        operation="C_GetAttributeValue",
        mechanism=None,
        parameters={
            **obs.parameters,
            "input_form": f"{obs.operation}.{obs.mechanism}",
            "check_method": "public_invariant",
        },
        context={**context, **observed},
        ckr=rv,
        behavior="returned" if rv == ck.CKR_OK else "refused",
        oracle_id="generated-session-key-public-metadata",
        comparison=comparison,
    )


_FOLLOWUP_FLAGS = {
    "C_Encrypt": ck.CKF_ENCRYPT,
    "C_Decrypt": ck.CKF_DECRYPT,
    "C_Sign": ck.CKF_SIGN,
    "C_Verify": ck.CKF_VERIFY,
    "C_DeriveKey": ck.CKF_DERIVE,
}


def _record_success_before_followup(
    objects: OwnedObjects,
    primary: CryptoObservation,
    mechanism: ck.CKM,
    operation: str,
    *,
    comparison: Comparison = "not_applicable",
    facts: PublicFields | None = None,
    missing_metadata: bool = False,
) -> bool:
    """Name an unattempted effect on the preceding actual CKR, never invent a call."""
    session = objects.session
    available = session.raw.available_function_names()
    entries = {operation, "C_GetMechanismInfo"}
    if operation != "C_DeriveKey":
        entries.add(operation + "Init")
    error = None
    status = None
    if not session.has_mechanism(str(mechanism)):
        status = "mechanism-not-listed"
    elif not entries.issubset(available):
        status = "entry-unavailable"
    else:
        info = read_metadata(session, mechanism)
        if info["ckrs"][-1] != ck.CKR_OK:
            status = "flags-error"
            error = info["ckrs"][-1]
        elif "flags" not in info:
            status = "flags-unproven"
        elif not info["flags"] & _FOLLOWUP_FLAGS[operation]:
            status = "flag-not-advertised"
    context = dict(facts or {})
    absent = ["metadata-entry-unavailable"] if missing_metadata else []
    if status is not None:
        absent.append(f"{operation}-{status}")
    if absent:
        context["effect"] = ".".join(absent)
    primary.complete(comparison=comparison, facts=context)
    if error is not None:
        fail_measurement(primary.record_property, "C_GetMechanismInfo", error, mechanism)
    return status is None


def _effect_observation(
    primary: CryptoObservation,
    mechanism: ck.CKM,
    operation: str,
    *,
    check: bool = False,
) -> CryptoObservation:
    context: PublicFields = {
        **primary.parameters,
        "input_form": f"{primary.operation}.{primary.mechanism}",
        "message_length": len(_MESSAGE),
    }
    if mechanism in (ck.CKM_AES_XTS, ck.CKM_CHACHA20, ck.CKM_SALSA20, ck.CKM_HKDF_DERIVE):
        context["mechanism_parameters"] = "explicit"
        if mechanism != ck.CKM_HKDF_DERIVE:
            context["iv_length"] = {
                ck.CKM_AES_XTS: 16,
                ck.CKM_CHACHA20: 12,
                ck.CKM_SALSA20: 8,
            }[mechanism]
    else:
        context["mechanism_parameters"] = "null"
    if primary.operation == "C_DeriveKey" and mechanism == ck.CKM_AES_ECB:
        context.update(key_type="CKK_AES", target_key_bits=128)
    if check:
        context["check_method"] = "same_provider_round_trip"
    return CryptoObservation(
        operation=operation,
        mechanism=mechanism,
        parameters=context,
        oracle_id="generated-owned-key-same-provider-roundtrip",
        record_property=primary.record_property,
        call_shape="sequence",
    )


def _cipher_params(mechanism: ck.CKM) -> PackedMechanism:
    if mechanism == ck.CKM_AES_XTS:
        return mech_bytes(mechanism, bytes(16))
    if mechanism == ck.CKM_CHACHA20:
        return mech_chacha20(mechanism, bytes(12))
    if mechanism == ck.CKM_SALSA20:
        return mech_salsa20(mechanism, bytes(8))
    return mech_simple(mechanism)


def _cipher(objects: OwnedObjects, parent: CryptoObservation, key: int, mechanism: ck.CKM) -> None:
    s = objects.session
    enc = _effect_observation(parent, mechanism, "C_Encrypt")
    enc.parameters.update(check_method="public_invariant", output_length=len(_MESSAGE))
    enc.oracle_id = "generated-key-cipher-output-width"
    try:
        ciphertext = encrypt_single(
            s.raw,
            s.sh,
            key,
            mechanism,
            _MESSAGE,
            mech_param=_cipher_params(mechanism),
            output_size_hint=len(_MESSAGE),
        )
    except CkrAssertionError as exc:
        if not enc.refusal_if_measured(int(exc.rv), exc.operation or "C_Encrypt"):
            raise
        return
    facts: PublicFields = {"returned_length": len(ciphertext)}
    if len(ciphertext) != len(_MESSAGE):
        enc.complete(
            comparison="mismatch",
            facts={**facts, "effect": "C_Decrypt-unattempted-width-mismatch"},
        )
        return
    if not _record_success_before_followup(
        objects,
        enc,
        mechanism,
        "C_Decrypt",
        comparison="match",
        facts=facts,
    ):
        return
    dec = _effect_observation(parent, mechanism, "C_Decrypt", check=True)
    try:
        plaintext = decrypt_single(
            s.raw,
            s.sh,
            key,
            mechanism,
            ciphertext,
            mech_param=_cipher_params(mechanism),
            output_size_hint=len(ciphertext),
        )
    except CkrAssertionError as exc:
        if not dec.refusal_if_measured(int(exc.rv), exc.operation or "C_Decrypt"):
            raise
        return
    dec.complete(
        comparison="match" if plaintext == _MESSAGE else "mismatch",
        facts={"returned_length": len(plaintext)},
    )


def _signature_use(
    objects: OwnedObjects,
    parent: CryptoObservation,
    signing: int,
    verifying: int,
    mechanism: ck.CKM,
    width: int,
    *,
    packed: PackedMechanism | None = None,
) -> None:
    s = objects.session
    sign = _effect_observation(parent, mechanism, "C_Sign")
    sign.parameters.update(check_method="public_invariant", signature_length=width)
    sign.oracle_id = "generated-signature-length"
    if packed is not None:
        sign.parameters["mechanism_parameters"] = "explicit"
    try:
        tag = sign_single(
            s.raw, s.sh, signing, mechanism, _MESSAGE, mech_param=packed, output_size_hint=width
        )
    except CkrAssertionError as exc:
        if not sign.refusal_if_measured(int(exc.rv), exc.operation or "C_Sign"):
            raise
        return
    facts: PublicFields = {"returned_length": len(tag)}
    if len(tag) != width:
        sign.complete(
            comparison="mismatch",
            facts={**facts, "effect": "C_Verify-unattempted-width-mismatch"},
        )
        return
    if not _record_success_before_followup(
        objects,
        sign,
        mechanism,
        "C_Verify",
        comparison="match",
        facts=facts,
    ):
        return
    verify = _effect_observation(parent, mechanism, "C_Verify", check=True)
    if packed is not None:
        verify.parameters["mechanism_parameters"] = "explicit"
    mechanism_args = packed if packed is not None else mech_simple(mechanism)
    rv = int(s.raw.C_VerifyInit(s.sh, mechanism_args.byref(), verifying))
    if rv != ck.CKR_OK:
        if not verify.refusal_if_measured(rv, "C_VerifyInit"):
            raise unexpected_return("C_VerifyInit", rv)
        return
    rv = int(
        s.raw.C_Verify(s.sh, to_ubyte_buf(_MESSAGE), len(_MESSAGE), to_ubyte_buf(tag), len(tag))
    )
    if rv == ck.CKR_OK:
        verify.complete(comparison="match")
    else:
        if rv not in _MAC_REFUSALS:
            _cancel_operation(s.raw, s.sh, int(ck.CKF_VERIFY))
        if not verify.refusal_if_measured(rv, "C_Verify", extra_rejections=_MAC_REFUSALS):
            raise unexpected_return("C_Verify", rv)


def _hkdf(objects: OwnedObjects, parent: CryptoObservation, base: int) -> None:
    s = objects.session
    # Fresh generated base bytes are deliberately unknown to the host. A
    # successful independent invocation is observable, not an HKDF KAT.
    derive = _effect_observation(parent, ck.CKM_HKDF_DERIVE, "C_DeriveKey")
    params = mech_hkdf(
        derive.mechanism, hash_mech=ck.CKM_SHA256, salt=bytes(range(13)), info=_MESSAGE
    )
    derive.parameters.update(
        digest_name="sha256", mode="extract-expand", salt_length=13, context_length=len(_MESSAGE)
    )
    try:
        derived = objects.add(
            lambda: derive_key(
                s.raw,
                s.sh,
                base,
                derive.mechanism,
                {**_AES_EFFECT, ck.CKA_VALUE_LEN: 16, ck.CKA_DECRYPT: True},
                mech_param=params,
            )
        )
    except CkrAssertionError as exc:
        if not derive.refusal_if_measured(int(exc.rv), "C_DeriveKey"):
            raise
        return
    if _record_success_before_followup(objects, derive, ck.CKM_AES_ECB, "C_Encrypt"):
        _cipher(objects, derive, derived, ck.CKM_AES_ECB)


@pytest.mark.parametrize("name", tuple(_RECIPES))
def test_generated_secret_key_workflow(
    disposable_objects: OwnedObjects, record_property: RecordProperty, name: str
) -> None:
    recipe = _RECIPES[name]
    obs = CryptoObservation(
        "C_GenerateKey",
        recipe.generator,
        {
            "target_key_bits": 8 * recipe.key_bytes,
            "key_type": str(recipe.key_type),
            "key_usage": recipe.use,
            "mechanism_parameters": "null",
        },
        "new-owned-session-key",
        record_property,
    )
    key = _generate(disposable_objects, obs, recipe)
    if key is None:
        return
    operation = {"mac": "C_Sign", "cipher": "C_Encrypt", "hkdf": "C_DeriveKey"}[recipe.use]
    has_metadata = (
        "C_GetAttributeValue" in disposable_objects.session.raw.available_function_names()
    )
    effect_ready = _record_success_before_followup(
        disposable_objects,
        obs,
        recipe.operation_mechanism,
        operation,
        missing_metadata=not has_metadata,
    )
    if has_metadata:
        _metadata(disposable_objects, obs, key, recipe.key_type, recipe.key_bytes)
    if not effect_ready:
        return
    if recipe.use == "mac":
        _signature_use(
            disposable_objects, obs, key, key, recipe.operation_mechanism, recipe.tag_bytes
        )
    elif recipe.use == "cipher":
        _cipher(disposable_objects, obs, key, recipe.operation_mechanism)
    else:
        _hkdf(disposable_objects, obs, key)


@dataclass(frozen=True)
class _Pair:
    generator: ck.CKM
    key_type: ck.CKK
    bits: int
    effect: ck.CKM
    signature_bytes: int
    curve: str | None = None


_PAIRS = {
    "rsa-2048": _Pair(ck.CKM_RSA_PKCS_KEY_PAIR_GEN, ck.CKK_RSA, 2048, ck.CKM_SHA256_RSA_PKCS, 256),
    "rsa-3072": _Pair(ck.CKM_RSA_PKCS_KEY_PAIR_GEN, ck.CKK_RSA, 3072, ck.CKM_SHA256_RSA_PKCS, 384),
    "rsa-x931": _Pair(ck.CKM_RSA_X9_31_KEY_PAIR_GEN, ck.CKK_RSA, 2048, ck.CKM_SHA256_RSA_PKCS, 256),
    "dsa-2048": _Pair(ck.CKM_DSA_KEY_PAIR_GEN, ck.CKK_DSA, 2048, ck.CKM_DSA_SHA256, 64),
    "ec-extra-p256": _Pair(
        ck.CKM_EC_KEY_PAIR_GEN_W_EXTRA_BITS, ck.CKK_EC, 256, ck.CKM_ECDSA_SHA256, 64, "P-256"
    ),
    "ec-extra-p384": _Pair(
        ck.CKM_EC_KEY_PAIR_GEN_W_EXTRA_BITS, ck.CKK_EC, 384, ck.CKM_ECDSA_SHA384, 96, "P-384"
    ),
    "ed25519": _Pair(
        ck.CKM_EC_EDWARDS_KEY_PAIR_GEN, ck.CKK_EC_EDWARDS, 255, ck.CKM_EDDSA, 64, "Ed25519"
    ),
    "ed448": _Pair(
        ck.CKM_EC_EDWARDS_KEY_PAIR_GEN, ck.CKK_EC_EDWARDS, 448, ck.CKM_EDDSA, 114, "Ed448"
    ),
}


@pytest.mark.parametrize("name", tuple(_PAIRS))
def test_generated_signing_pair_workflow(
    disposable_objects: OwnedObjects, record_property: RecordProperty, name: str
) -> None:
    """Keep the generation return and ordinary paired sign/verify distinct."""
    recipe = _PAIRS[name]
    s = disposable_objects.session
    fields: PublicFields = {
        "key_bits": recipe.bits,
        "key_type": str(recipe.key_type),
        "key_usage": "sign-verify",
        "mechanism_parameters": "null",
        "signature_length": recipe.signature_bytes,
    }
    public: dict[ck.CKA, bool | int | bytes] = {
        ck.CKA_TOKEN: False,
        ck.CKA_PRIVATE: False,
        ck.CKA_VERIFY: True,
    }
    packed: PackedMechanism | None
    if recipe.curve:
        edwards = recipe.key_type == ck.CKK_EC_EDWARDS
        fields.update(
            curve=recipe.curve,
            key_encoding="edwards-named-curve-oid" if edwards else "ec-named-curve-oid",
        )
        public[ck.CKA_EC_PARAMS] = encode_named_curve_parameters(recipe.curve)
        if edwards:
            # Ed448 needs the parameter. With one, Ed25519 would be Ed25519ctx.
            packed = mech_eddsa(recipe.effect) if recipe.curve == "Ed448" else None
        else:
            fields["digest_name"] = "sha256" if recipe.bits == 256 else "sha384"
            packed = None
    elif recipe.key_type == ck.CKK_DSA:
        fields.update(
            digest_name="sha256",
            key_encoding="dsa-domain-parameters",
            parameter_set="rfc6979-a.2.2-dsa-2048-256",
        )
        public.update(
            {ck.CKA_PRIME: DSA_2048_P, ck.CKA_SUBPRIME: DSA_2048_Q, ck.CKA_BASE: DSA_2048_G}
        )
        packed = None
    else:
        fields.update(digest_name="sha256", key_encoding="rsa-standard-exponent")
        public.update({ck.CKA_MODULUS_BITS: recipe.bits, ck.CKA_PUBLIC_EXPONENT: b"\x01\x00\x01"})
        packed = None
    obs = CryptoObservation(
        "C_GenerateKeyPair",
        recipe.generator,
        fields,
        "new-owned-signing-key-pair",
        record_property,
        call_shape="sequence",
    )
    obs.no_operation_if_unadvertised(s)
    obs.require_functions(
        s, "C_GetMechanismInfo", "C_GenerateKeyPair", "C_DestroyObject", check_flag=True
    )
    try:
        verify, sign = disposable_objects.add_pair(
            lambda: gen_keypair(
                s.raw, s.sh, recipe.generator, [], [], public, {**_OWNED, ck.CKA_SIGN: True}
            )
        )
    except CkrAssertionError as exc:
        if not obs.refusal_if_measured(
            int(exc.rv),
            "C_GenerateKeyPair",
            extra_rejections=(int(ck.CKR_CURVE_NOT_SUPPORTED), int(ck.CKR_DOMAIN_PARAMS_INVALID)),
        ):
            raise
        return
    if _record_success_before_followup(disposable_objects, obs, recipe.effect, "C_Sign"):
        _signature_use(
            disposable_objects,
            obs,
            sign,
            verify,
            recipe.effect,
            recipe.signature_bytes,
            packed=packed,
        )


# Fixed published/test-only inputs, not production password parameters.
_PBKDF2_CASES = {
    "sha1": (ck.CKP_PKCS5_PBKD2_HMAC_SHA1, b"password", b"salt", 2, 16, "rfc6070-prefix"),
    "sha256": (
        ck.CKP_PKCS5_PBKD2_HMAC_SHA256,
        b"public-profile-password",
        b"pkcs11-check-profile-salt",
        1024,
        32,
        "public-fixture",
    ),
}


@pytest.mark.parametrize("digest", tuple(_PBKDF2_CASES))
def test_pbkdf2_generation_public_effect(
    disposable_objects: OwnedObjects, record_property: RecordProperty, digest: str
) -> None:
    """Check PKCS #5 generation into one new opaque AES key with the Params2 ABI."""
    prf, password, salt, rounds, width, reference = _PBKDF2_CASES[digest]
    mechanism = ck.CKM_PKCS5_PBKD2
    obs = CryptoObservation(
        operation="C_GenerateKey",
        mechanism=mechanism,
        parameters={
            "digest_name": digest,
            "input_length": len(password),
            "salt_length": len(salt),
            "target_key_bits": 8 * width,
            "key_type": "CKK_AES",
            "key_usage": "encrypt",
            "mode": f"pkcs5-pbkdf2-params2-{rounds}-iterations",
            "mechanism_parameters": "explicit",
            "effect": "aes-ecb-known-answer",
        },
        oracle_id=f"host-pbkdf2-{digest}-{reference}-aes-effect",
        record_property=record_property,
        call_shape="sequence",
    )
    s = disposable_objects.session
    if not pbkdf2_params2_available(s.raw):
        obs.not_attempted("parameter_abi_unconfirmed", "CK_PKCS5_PBKD2_PARAMS2")
    obs.no_operation_if_unadvertised(s)
    try:
        expected = hashlib.pbkdf2_hmac(digest, password, salt, rounds, width)
    except (AttributeError, ValueError):  # A Python without OpenSSL does not have the function.
        obs.not_attempted("host_oracle_unavailable")
        return
    packed = mech_pbkdf2(mechanism, salt=salt, iterations=rounds, prf=prf, password=password)
    key = _generate_owned(disposable_objects, obs, {**_AES_EFFECT, ck.CKA_VALUE_LEN: width}, packed)
    if key is not None:
        measure_produced_aes_effect(disposable_objects, obs, key, expected)


def test_generated_hotp_key_public_metadata(
    disposable_objects: OwnedObjects, record_property: RecordProperty
) -> None:
    """Observe HOTP key generation, independent of OTP issuance or validation."""
    mechanism = ck.CKM_HOTP_KEY_GEN
    width = 20  # RFC 4226's recommended shared secret size; test fixture only.
    obs = CryptoObservation(
        operation="C_GenerateKey",
        mechanism=mechanism,
        parameters={
            "target_key_bits": 8 * width,
            "key_type": "CKK_HOTP",
            "key_usage": "otp-key-generation",
            "mode": "decimal-6",
            "mechanism_parameters": "null",
        },
        oracle_id="new-owned-hotp-session-key",
        record_property=record_property,
    )
    key = _generate_owned(
        disposable_objects,
        obs,
        {
            **_OWNED,
            ck.CKA_CLASS: ck.CKO_OTP_KEY,
            ck.CKA_KEY_TYPE: ck.CKK_HOTP,
            ck.CKA_VALUE_LEN: width,
            ck.CKA_OTP_FORMAT: ck.CK_OTP_FORMAT_DECIMAL,
            ck.CKA_OTP_LENGTH: 6,
        },
        mech_simple(mechanism),
    )
    if key is not None:
        if "C_GetAttributeValue" not in disposable_objects.session.raw.available_function_names():
            obs.complete(
                comparison="not_applicable", facts={"effect": "metadata-entry-unavailable"}
            )
        else:
            obs.complete(comparison="not_applicable")
            _metadata(disposable_objects, obs, key, ck.CKK_HOTP, width)
