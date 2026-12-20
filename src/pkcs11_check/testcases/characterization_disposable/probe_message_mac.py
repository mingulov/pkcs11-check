"""Equivalent HMAC and CMAC inputs across four classic and message call forms."""

import hmac
from dataclasses import dataclass
from functools import partial

import pytest

from pkcs11_check.raw import types_std as ck
from pkcs11_check.raw.pack import mech_simple
from pkcs11_check.raw.recipes import import_secret_key
from pkcs11_check.testcases.characterization._measure import RecordProperty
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


@dataclass(frozen=True)
class _Vector:
    mechanism: ck.CKM
    key_type: ck.CKK
    key: bytes
    data: bytes
    answer: bytes | None
    oracle: str


_VECTORS = {
    "hmac-sha256-short": _Vector(
        ck.CKM_SHA256_HMAC,
        ck.CKK_GENERIC_SECRET,
        b"\x0b" * 20,
        b"Hi There",
        bytes.fromhex("b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7"),
        "rfc4231-case1-sha256",
    ),
    "hmac-sha256-width": _Vector(
        ck.CKM_SHA256_HMAC,
        ck.CKK_GENERIC_SECRET,
        b"\x0b" * 32,
        b"Hi There",
        None,
        "host-hmac-sha256-digest-width",
    ),
    "hmac-sha256-long": _Vector(
        ck.CKM_SHA256_HMAC,
        ck.CKK_GENERIC_SECRET,
        b"\xaa" * 131,
        b"Test Using Larger Than Block-Size Key - Hash Key First",
        bytes.fromhex("60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54"),
        "rfc4231-case6-sha256",
    ),
    "aes-cmac": _Vector(
        ck.CKM_AES_CMAC,
        ck.CKK_AES,
        bytes.fromhex("2b7e151628aed2a6abf7158809cf4f3c"),
        bytes.fromhex(
            "6bc1bee22e409f96e93d7e117393172aae2d8a571e03ac9c9eb76fac45af8e5130c81c46a35ce411"
        ),
        bytes.fromhex("dfa66747de9ae63030ca32611497c827"),
        "rfc4493-example3-aes-cmac",
    ),
}


@pytest.mark.parametrize("direction", ("sign", "verify"))
@pytest.mark.parametrize("shape", ("single", "multipart", "message", "message_multipart"))
@pytest.mark.parametrize("vector_id", tuple(_VECTORS))
def test_mac_call_forms(
    disposable_objects: OwnedObjects,
    record_property: RecordProperty,
    vector_id: str,
    shape: SignatureShape,
    direction: SignatureDirection,
) -> None:
    vector = _VECTORS[vector_id]
    form = SignatureForm(direction, shape)
    sign = direction == "sign"
    split = len(vector.data) // 2
    parts = (
        (vector.data[:split], vector.data[split:])
        if shape in ("multipart", "message_multipart")
        else (vector.data,)
    )
    tag_bytes = 16 if vector.key_type == ck.CKK_AES else 32
    obs = CryptoObservation(
        form.operation,
        vector.mechanism,
        {
            "check_method": "known_answer" if vector.answer else "independent_implementation",
            "key_bits": len(vector.key) * 8,
            "key_type": str(vector.key_type),
            "key_usage": direction,
            "message_length": len(vector.data),
            "chunk_lengths": [len(part) for part in parts],
            "tag_bits": tag_bytes * 8,
            "mechanism_parameters": "null",
            "output_buffer": "single_known_capacity" if sign else "external_tag",
            **({"output_capacity": tag_bytes} if sign else {}),
        },
        vector.oracle,
        record_property,
        call_shape=shape,
        import_key_encoding="aes" if vector.key_type == ck.CKK_AES else "generic-secret",
    )
    try:
        answer = vector.answer or hmac.digest(vector.key, vector.data, "sha256")
    except ValueError:
        obs.not_attempted("host_oracle_unavailable")
        return
    s = disposable_objects.session
    create = partial(
        import_secret_key,
        s.raw,
        s.sh,
        vector.key_type,
        vector.key,
        {
            ck.CKA_TOKEN: False,
            ck.CKA_PRIVATE: False,
            ck.CKA_SENSITIVE: True,
            ck.CKA_EXTRACTABLE: False,
            ck.CKA_SIGN if sign else ck.CKA_VERIFY: True,
        },
    )
    packed = mech_simple(vector.mechanism)
    if sign:
        form.sign_checked(
            disposable_objects,
            obs,
            create,
            packed,
            parts,
            tag_bytes,
            partial(hmac.compare_digest, answer),
        )
    else:
        form.verify_checked(disposable_objects, obs, create, packed, parts, answer)
