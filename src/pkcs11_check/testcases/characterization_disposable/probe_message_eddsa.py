"""Pure and explicit EdDSA controls in four classic and message call forms."""

import hmac
from dataclasses import dataclass
from functools import partial
from typing import Literal

import pytest
from cryptography.exceptions import UnsupportedAlgorithm
from cryptography.hazmat.primitives.asymmetric import ed448, ed25519

from pkcs11_check.raw import types_std as ck
from pkcs11_check.raw.ec import encode_edwards_curve_name_parameters, encode_named_curve_parameters
from pkcs11_check.raw.pack import mech_simple
from pkcs11_check.raw.pack_mechanisms import mech_eddsa
from pkcs11_check.raw.recipes import import_ec_private_key, import_ec_public_key
from pkcs11_check.testcases.characterization._measure import RecordProperty, public_vector_or_skip
from pkcs11_check.testcases.characterization_disposable._crypto import (
    CryptoObservation,
    OwnedObjects,
)
from pkcs11_check.testcases.characterization_disposable._crypto import (
    disposable_objects as disposable_objects,
)
from pkcs11_check.testcases.characterization_disposable._message_ops import (
    SignatureDirection,
    SignatureForm,
    SignatureShape,
)
from pkcs11_check.testcases.characterization_disposable.probe_verify import (
    public_vector,
    with_either_point,
)


@dataclass(frozen=True)
class _EdwardsRecipe:
    curve: Literal["Ed25519", "Ed448"]
    scheme: str
    vector: str
    explicit: bool


# RFC 8410's algorithm OID selects pure EdDSA. A named RFC 8032 key
# and explicit parameters select the scheme described by those parameters.
_RECIPES = {
    "ed25519-null": _EdwardsRecipe("Ed25519", "Ed25519", "ed25519-rfc8032-test3", False),
    "ed448-null": _EdwardsRecipe("Ed448", "Ed448", "ed448", False),
    "ed448-explicit": _EdwardsRecipe("Ed448", "Ed448", "ed448", True),
    "ed25519ctx-foo": _EdwardsRecipe("Ed25519", "Ed25519ctx", "ed25519ctx-foo", True),
    "ed25519ctx-bar": _EdwardsRecipe("Ed25519", "Ed25519ctx", "ed25519ctx-bar", True),
}
_FORMS = ("single", "multipart", "message", "message_multipart")
_VERIFY = {ck.CKA_TOKEN: False, ck.CKA_PRIVATE: False, ck.CKA_VERIFY: True}
_SIGN = {
    ck.CKA_TOKEN: False,
    ck.CKA_PRIVATE: False,
    ck.CKA_SIGN: True,
    ck.CKA_SENSITIVE: True,
    ck.CKA_EXTRACTABLE: False,
}


@pytest.mark.parametrize(
    ("recipe", "shape", "direction"),
    [
        pytest.param(recipe, shape, direction, id=f"{recipe}-{shape}-{direction}")
        for recipe, control in _RECIPES.items()
        for shape in _FORMS
        for direction in ("sign", "verify")
        # The host signing API can compute the pure and empty-context Ed448
        # controls. The held Ed25519ctx signatures exercise Verify alone.
        if direction == "verify" or control.scheme != "Ed25519ctx"
    ],
)
def test_eddsa_call_forms(
    disposable_objects: OwnedObjects,
    record_property: RecordProperty,
    recipe: str,
    shape: SignatureShape,
    direction: SignatureDirection,
) -> None:
    control = _RECIPES[recipe]
    form = SignatureForm(direction, shape)
    row = public_vector_or_skip(
        partial(public_vector, control.vector), record_property, form.operation, ck.CKM_EDDSA, shape
    )
    message = bytes.fromhex(row["message_hex"])
    context = bytes.fromhex(row.get("context_hex", ""))
    is_255 = control.curve == "Ed25519"
    width = 64 if is_255 else 114
    sign = direction == "sign"
    if control.explicit:
        encoding = "rfc8032-curve-name"
        ec_params = encode_edwards_curve_name_parameters("edwards25519" if is_255 else "edwards448")
        packed = mech_eddsa(ck.CKM_EDDSA, context_data=context or None)
    else:
        encoding = "rfc8410-oid"
        ec_params = encode_named_curve_parameters(control.curve)
        packed = mech_simple(ck.CKM_EDDSA)
    split = len(message) // 2
    parts = (
        (message[:split], message[split:])
        if shape in ("multipart", "message_multipart")
        else (message,)
    )
    obs = CryptoObservation(
        form.operation,
        ck.CKM_EDDSA,
        {
            "check_method": "independent_implementation" if sign else "known_answer",
            "curve": control.curve,
            "parameter_set": control.scheme,
            "key_type": "CKK_EC_EDWARDS",
            "key_encoding": encoding,
            "key_bits": 255 if is_255 else 448,
            "key_usage": direction,
            "fixture": control.vector,
            "mechanism_parameters": "explicit" if control.explicit else "null",
            "context_length": len(context),
            "message_length": len(message),
            "chunk_lengths": [len(part) for part in parts],
            "signature_length": width,
            "input_form": "provider_message",
            "output_buffer": "single_known_capacity" if sign else "external_signature",
            **({"output_capacity": width} if sign else {"point_encoding": "raw"}),
        },
        f"host-signature-{control.vector}" if sign else f"fixed-positive-{control.vector}",
        record_property,
        call_shape=shape,
    )
    s = disposable_objects.session
    if not sign:
        signature = bytes.fromhex(row["signature_hex"])
        assert len(signature) == width
        with_either_point(
            obs,
            lambda value: import_ec_public_key(
                s.raw,
                s.sh,
                ec_params=ec_params,
                ec_point=value,
                key_type=int(ck.CKK_EC_EDWARDS),
                attrs=_VERIFY,
            ),
            bytes.fromhex(row["public_hex"]),
            lambda shown, create: form.verify_checked(
                disposable_objects, shown, create, packed, parts, signature
            ),
        )
        return

    expected: bytes | None = None

    def create() -> int:
        nonlocal expected
        key_class = ed25519.Ed25519PrivateKey if is_255 else ed448.Ed448PrivateKey
        try:
            host_key = key_class.generate()
            expected = host_key.sign(message)
        except UnsupportedAlgorithm:
            return obs.not_attempted("host_oracle_unavailable")
        return import_ec_private_key(
            s.raw,
            s.sh,
            ec_params=ec_params,
            value=host_key.private_bytes_raw(),
            key_type=int(ck.CKK_EC_EDWARDS),
            attrs=_SIGN,
        )

    def matches(signature: bytes) -> bool:
        assert expected is not None
        return hmac.compare_digest(signature, expected)

    form.sign_checked(disposable_objects, obs, create, packed, parts, width, matches)
