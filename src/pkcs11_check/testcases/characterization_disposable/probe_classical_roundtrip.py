"""One-shot classical signatures checked only with the same provider's fresh public key."""

import ctypes
from collections.abc import Callable
from dataclasses import dataclass
from typing import Literal

import pytest
from cryptography.exceptions import InvalidSignature

from pkcs11_check.raw import types_std as ck
from pkcs11_check.raw.ec import (
    encode_edwards_curve_name_parameters,
    encode_named_curve_parameters,
)
from pkcs11_check.raw.pack import PackedMechanism, mech_ulong
from pkcs11_check.raw.pack_mechanisms import mech_eddsa
from pkcs11_check.raw.recipes import OutputLengthOverrunError, gen_keypair, to_ubyte_buf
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
    disposable_objects as disposable_objects,  # pytest fixture
)
from pkcs11_check.testcases.characterization_disposable.probe_key_workflows import _OWNED


@dataclass(frozen=True)
class _RoundTrip:
    generator: ck.CKM
    mechanism: ck.CKM
    ec_params: bytes
    signature_length: int
    message: bytes
    public_shape: PublicFields
    pack: Callable[[], PackedMechanism]


def _xeddsa_recipe(curve: Literal["X25519", "X448"], bits: int, width: int) -> _RoundTrip:
    return _RoundTrip(
        ck.CKM_EC_MONTGOMERY_KEY_PAIR_GEN,
        ck.CKM_XEDDSA,
        encode_named_curve_parameters(curve),
        width,
        b"pkcs11-check positive XEdDSA signature v1",
        {
            "curve": curve,
            "key_type": "CKK_EC_MONTGOMERY",
            "key_bits": bits,
            "key_encoding": "rfc8410-oid",
            "mode": "xeddsa-same-provider",
            "digest_name": "sha512",
        },
        # OASIS Table 76: CK_XEDDSA_PARAMS has one CK_XEDDSA_HASH_TYPE (CK_ULONG).
        lambda: mech_ulong(ck.CKM_XEDDSA, ck.CKM_SHA512),
    )


_X25519 = _xeddsa_recipe("X25519", 255, 64)
# Signal's XEdDSA §6 uses SHA-512 and b=456 bits, i.e. 114 signature octets.
_X448 = _xeddsa_recipe("X448", 448, 114)


def _edwards_recipe(
    curve_name: Literal["edwards25519", "edwards448"],
    scheme: str,
    *,
    context: bytes | None = None,
    prehash: bool = False,
) -> _RoundTrip:
    is25519 = curve_name == "edwards25519"
    return _RoundTrip(
        ck.CKM_EC_EDWARDS_KEY_PAIR_GEN,
        ck.CKM_EDDSA,
        encode_edwards_curve_name_parameters(curve_name),
        64 if is25519 else 114,
        b"pkcs11-check positive RFC 8032 signature v1",
        {
            "curve": "Ed25519" if is25519 else "Ed448",
            "key_type": "CKK_EC_EDWARDS",
            "key_bits": 255 if is25519 else 448,
            "key_encoding": "rfc8032-curve-name",
            "parameter_set": scheme,
            "mode": "eddsa-same-provider",
            "context_length": len(context or b""),
            **({"digest_name": "sha512" if is25519 else "shake256"} if prehash else {}),
        },
        lambda: mech_eddsa(ck.CKM_EDDSA, context_data=context, prehash=prehash),
    )


_EDWARDS = {
    "ed25519ctx": _edwards_recipe("edwards25519", "Ed25519ctx", context=b"foo"),
    "ed25519ph": _edwards_recipe("edwards25519", "Ed25519ph", prehash=True),
    "ed25519ph-context": _edwards_recipe("edwards25519", "Ed25519ph", context=b"foo", prehash=True),
    "ed448": _edwards_recipe("edwards448", "Ed448"),
    "ed448-context": _edwards_recipe("edwards448", "Ed448", context=b"foo"),
    "ed448ph": _edwards_recipe("edwards448", "Ed448ph", prehash=True),
    "ed448ph-context": _edwards_recipe("edwards448", "Ed448ph", context=b"foo", prehash=True),
}
_SIG_REFUSALS = (int(ck.CKR_SIGNATURE_INVALID), int(ck.CKR_SIGNATURE_LEN_RANGE))


def capture_fixed_signature(
    objects: OwnedObjects,
    obs: CryptoObservation,
    private: int,
    packed: PackedMechanism,
    data: bytes,
    width: int,
    *,
    verify_externally: Callable[[bytes], None] | None = None,
) -> bytes | None:
    """Sign once at a known width; preserve terminal CKR and cleanup separately."""
    raw, sh = objects.session.raw, objects.session.sh
    rv = int(raw.C_SignInit(sh, packed.byref(), private))
    if rv != ck.CKR_OK:
        if not obs.refusal_if_measured(rv, "C_SignInit"):
            raise unexpected_return("C_SignInit", rv)
        return None

    signature = (ck.CK_BYTE * width)()
    length = ck.CK_ULONG(width)
    input_buffer = to_ubyte_buf(data)
    rv = int(raw.C_Sign(sh, input_buffer, len(data), signature, ctypes.byref(length)))
    if rv != ck.CKR_OK:
        facts: PublicFields = {}
        if rv in (ck.CKR_BUFFER_TOO_SMALL, ck.CKR_PENDING):
            # Do not retry with a provider-chosen size or destroy an active key.
            objects.defer_destroy_until_session_close(private)
            facts["cleanup_deferred_to_session_close"] = True
        if rv == ck.CKR_BUFFER_TOO_SMALL and length.value != width:
            facts["returned_length"] = length.value
        if not obs.refusal_if_measured(rv, "C_Sign", facts=facts):
            raise unexpected_return("C_Sign", rv)
        return None

    facts = {"returned_length": length.value}
    if length.value != width:
        obs.complete(comparison="mismatch", facts=facts)
        if length.value > width:
            raise OutputLengthOverrunError(call="C_Sign", capacity=width, reported=length.value)
        return None
    actual = bytes(signature)
    if verify_externally is None:
        obs.complete(comparison="not_applicable", facts=facts)
    else:
        try:
            verify_externally(actual)
        except InvalidSignature:
            obs.complete(comparison="mismatch", facts=facts)
        else:
            obs.complete(comparison="match", facts=facts)
    return actual


def _measure_round_trip(
    objects: OwnedObjects, record_property: RecordProperty, recipe: _RoundTrip
) -> None:
    s = objects.session
    base = {
        **recipe.public_shape,
        "signature_length": recipe.signature_length,
        "message_length": len(recipe.message),
        "input_form": "provider_message",
        "mechanism_parameters": "explicit",
    }
    sign = CryptoObservation(
        "C_Sign",
        recipe.mechanism,
        {
            **base,
            "key_usage": "sign",
            "output_capacity": recipe.signature_length,
            "output_buffer": "single_known_capacity",
        },
        "classical-generated-signature-width",
        record_property,
    )
    verify = CryptoObservation(
        "C_Verify",
        recipe.mechanism,
        {**base, "key_usage": "verify", "check_method": "same_provider_round_trip"},
        "same-provider-classical-signature-roundtrip",
        record_property,
    )
    generation = CryptoObservation(
        "C_GenerateKeyPair",
        recipe.generator,
        {
            **recipe.public_shape,
            "key_usage": "sign-verify",
            "mechanism_parameters": "null",
        },
        "owned-classical-signature-keypair",
        record_property,
    )
    sign.no_operation_if_unadvertised(s)
    sign.require_functions(s, "C_SignInit", "C_Sign")
    # A missing consumer makes this particular round trip ineligible before
    # native dispatch; a late Profile skip would drop the producer receipts.
    verify.require_functions(s, "C_VerifyInit", "C_Verify")
    generation.no_operation_if_unadvertised(s)
    generation.require_functions(
        s, "C_GetMechanismInfo", "C_GenerateKeyPair", "C_DestroyObject", check_flag=True
    )
    try:
        public, private = objects.add_pair(
            lambda: gen_keypair(
                s.raw,
                s.sh,
                recipe.generator,
                [],
                [],
                {
                    ck.CKA_PRIVATE: False,
                    ck.CKA_TOKEN: False,
                    ck.CKA_VERIFY: True,
                    ck.CKA_EC_PARAMS: recipe.ec_params,
                },
                {**_OWNED, ck.CKA_SIGN: True},
            )
        )
    except CkrAssertionError as exc:
        if not generation.refusal_if_measured(
            int(exc.rv), "C_GenerateKeyPair", extra_rejections=(int(ck.CKR_CURVE_NOT_SUPPORTED),)
        ):
            raise
        return
    generation.complete(comparison="not_applicable")

    signature = capture_fixed_signature(
        objects, sign, private, recipe.pack(), recipe.message, recipe.signature_length
    )
    if signature is None:
        return
    packed = recipe.pack()  # The fresh Verify parameter cannot borrow mutated Sign storage.
    rv = int(s.raw.C_VerifyInit(s.sh, packed.byref(), public))
    if rv != ck.CKR_OK:
        if not verify.refusal_if_measured(rv, "C_VerifyInit"):
            raise unexpected_return("C_VerifyInit", rv)
        return
    data = to_ubyte_buf(recipe.message)
    sig = to_ubyte_buf(signature)
    rv = int(s.raw.C_Verify(s.sh, data, len(data), sig, len(sig)))
    if rv != ck.CKR_OK:
        if not verify.refusal_if_measured(rv, "C_Verify", extra_rejections=_SIG_REFUSALS):
            raise unexpected_return("C_Verify", rv)
        return
    verify.complete(comparison="match")


def test_xeddsa_x25519_roundtrip(
    disposable_objects: OwnedObjects, record_property: RecordProperty
) -> None:
    """X25519/SHA-512 checked by the matching provider-owned public key, not by the host."""
    _measure_round_trip(disposable_objects, record_property, _X25519)


def test_xeddsa_x448_roundtrip(
    disposable_objects: OwnedObjects, record_property: RecordProperty
) -> None:
    """X448/SHA-512 checked by the matching provider-owned public key, not by the host."""
    _measure_round_trip(disposable_objects, record_property, _X448)


@pytest.mark.parametrize("recipe_id", tuple(_EDWARDS))
def test_eddsa_generated_context_roundtrip(
    disposable_objects: OwnedObjects, record_property: RecordProperty, recipe_id: str
) -> None:
    """Check selected RFC 8032 instances with a fresh pair, without a host Sign oracle."""
    _measure_round_trip(disposable_objects, record_property, _EDWARDS[recipe_id])
