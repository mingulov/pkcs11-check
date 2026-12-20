"""Safe positive AES encryption and decryption against external expected bytes."""

import json
from importlib.resources import files
from typing import Any, Literal

import pytest

from pkcs11_check.raw.pack import mech_bytes, mech_simple
from pkcs11_check.raw.pack_mechanisms import mech_gcm
from pkcs11_check.raw.recipes import decrypt_single, encrypt_single, import_secret_key
from pkcs11_check.raw.rv import CkrAssertionError
from pkcs11_check.raw.types_std import (
    CKA_DECRYPT,
    CKA_ENCRYPT,
    CKA_EXTRACTABLE,
    CKA_PRIVATE,
    CKA_SENSITIVE,
    CKA_TOKEN,
    CKK_AES,
    CKM_AES_CBC,
    CKM_AES_ECB,
    CKM_AES_GCM,
)
from pkcs11_check.testcases.characterization._measure import RecordProperty, public_vector_or_skip
from pkcs11_check.testcases.characterization_disposable._crypto import (
    CryptoObservation,
    OwnedObjects,
)
from pkcs11_check.testcases.characterization_disposable._crypto import (
    disposable_objects as disposable_objects,  # pytest fixture
)

_MODES = {"ecb": CKM_AES_ECB, "cbc": CKM_AES_CBC, "gcm": CKM_AES_GCM}
_VECTOR_IDS = tuple(
    (mode, f"aes_{mode}_{bits}_{shape}")
    for mode, shapes in (
        ("ecb", ("2blocks",)),
        ("cbc", ("2blocks",)),
        ("gcm", ("with_aad", "no_aad")),
    )
    for bits in (128, 192, 256)
    for shape in shapes
)


def aes_vector(mode: str, vector_id: str) -> dict[str, Any]:
    """A pinned positive row from the package-owned public vector family."""
    data = files("pkcs11_check.testcases.data").joinpath("mechanism_vectors", f"aes_{mode}.json")
    if mode not in _MODES or not data.is_file():
        pytest.skip("Bundled public AES vector unavailable; operation not attempted")
    doc = json.loads(data.read_text(encoding="utf-8"))
    rows = [r for r in doc["vectors"] if r["id"] == vector_id and r["type"] == "positive"]
    if len(rows) != 1:
        pytest.skip("Exact public AES vector unavailable; operation not attempted")
    row: dict[str, Any] = rows[0]
    return row


@pytest.mark.parametrize(("mode", "vector_id"), _VECTOR_IDS, ids=[v for _, v in _VECTOR_IDS])
@pytest.mark.parametrize("direction", ("encrypt", "decrypt"))
def test_aes_public_known_answer(
    disposable_objects: OwnedObjects,
    record_property: RecordProperty,
    mode: str,
    vector_id: str,
    direction: Literal["encrypt", "decrypt"],
) -> None:
    slot = disposable_objects.session
    mech = _MODES[mode]
    enc = direction == "encrypt"
    operation = "C_Encrypt" if enc else "C_Decrypt"
    vector = public_vector_or_skip(
        lambda: aes_vector(mode, vector_id), record_property, operation, mech
    )
    params = vector["params"]
    data = bytes.fromhex(vector["plaintext_hex"])
    ciphertext = bytes.fromhex(vector["ciphertext_hex"]) + bytes.fromhex(vector.get("tag_hex", ""))
    iv = bytes.fromhex(params.get("iv_hex", ""))
    aad = bytes.fromhex(params.get("aad_hex", ""))
    key_bytes = bytes.fromhex(vector["key_hex"])
    if mode == "gcm":
        packed = mech_gcm(mech, iv, aad=aad or None, tag_bits=params["tag_bits"])
    elif mode == "cbc":
        packed = mech_bytes(mech, iv)
    else:
        packed = mech_simple(mech)

    obs = CryptoObservation(
        operation=operation,
        mechanism=mech,
        parameters={
            "check_method": "known_answer",
            "key_bits": vector["key_bits"],
            "key_usage": direction,
            "message_length": len(data),
            "iv_length": len(iv),
            "aad_length": len(aad),
            "tag_bits": params.get("tag_bits", 0),
            "output_buffer": "single_known_capacity",
        },
        oracle_id=f"bundled-{vector_id}",
        record_property=record_property,
        import_key_encoding="aes",
    )
    obs.no_operation_if_unadvertised(slot)
    obj = obs.import_handle(
        disposable_objects,
        lambda: import_secret_key(
            slot.raw,
            slot.sh,
            CKK_AES,
            key_bytes,
            {
                CKA_TOKEN: False,
                CKA_PRIVATE: False,
                CKA_SENSITIVE: True,
                CKA_EXTRACTABLE: False,
                CKA_ENCRYPT: enc,
                CKA_DECRYPT: not enc,
            },
        ),
    )

    expected = ciphertext if enc else data
    operation_fn = encrypt_single if enc else decrypt_single
    try:
        actual = operation_fn(
            slot.raw,
            slot.sh,
            obj,
            mech,
            data if enc else ciphertext,
            mech_param=packed,
            output_size_hint=len(expected),
        )
    except CkrAssertionError as exc:
        # The existing recipe annotates data-stage errors. Its preceding bare
        # expect_rv belongs only to Init, not to the subsequent Encrypt/Decrypt.
        if not obs.refusal_if_measured(int(exc.rv), exc.operation or f"{operation}Init"):
            raise
        return
    obs.complete(comparison="match" if actual == expected else "mismatch")
