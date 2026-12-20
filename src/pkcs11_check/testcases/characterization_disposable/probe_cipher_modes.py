"""Independent positive CBC-PAD, CTR, CCM and ChaCha20-Poly1305 anchors."""

import json
from importlib.resources import files
from typing import Any, Literal

import pytest

from pkcs11_check.raw.pack_mechanisms import (
    mech_cbc_pad,
    mech_ccm,
    mech_chacha20_poly1305,
    mech_ctr,
)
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
    CKK_CHACHA20,
    CKM_AES_CBC_PAD,
    CKM_AES_CCM,
    CKM_AES_CTR,
    CKM_CHACHA20_POLY1305,
)
from pkcs11_check.testcases.characterization._measure import RecordProperty, public_vector_or_skip
from pkcs11_check.testcases.characterization_disposable._crypto import (
    CryptoObservation,
    OwnedObjects,
)
from pkcs11_check.testcases.characterization_disposable._crypto import (
    disposable_objects as disposable_objects,
)

_MODES = {
    "aes_cbc_pad": (CKM_AES_CBC_PAD, CKK_AES, "pkcs7-padding"),
    "aes_ctr": (CKM_AES_CTR, CKK_AES, "ctr-counter128"),
    "aes_ccm": (CKM_AES_CCM, CKK_AES, "ccm-explicit-data-length"),
    "chacha20_poly1305": (CKM_CHACHA20_POLY1305, CKK_CHACHA20, "ietf-nonce96"),
}
# All pinned positive vectors for these four modes. Direction uses independent
# input/output pairs, not another provider call. Later corpus additions do not
# silently change the comparison profile.
_VECTORS = (
    *(
        (name, f"{name}_{bits}_{length}")
        for name, length in (("aes_cbc_pad", "31bytes"), ("aes_ctr", "32bytes"))
        for bits in (128, 192, 256)
    ),
    *(
        ("aes_ccm", f"aes_ccm_{bits}_{aad}_aad")
        for bits in (128, 192, 256)
        for aad in ("no", "with")
    ),
    ("chacha20_poly1305", "chacha20_poly1305_256_with_aad"),
)


def _positive_vector(name: str, vector_id: str) -> dict[str, Any]:
    package = files("pkcs11_check.testcases.data").joinpath("mechanism_vectors", f"{name}.json")
    if not package.is_file():
        pytest.skip("Bundled positive cipher vectors unavailable; operation not attempted")
    doc = json.loads(package.read_text(encoding="utf-8"))
    result = [vec for vec in doc["vectors"] if vec["id"] == vector_id and vec["type"] == "positive"]
    if len(result) != 1:
        pytest.skip("Exact positive cipher vector unavailable; operation not attempted")
    vector: dict[str, Any] = result[0]
    return vector


@pytest.mark.parametrize(("name", "vector_id"), _VECTORS, ids=[row[1] for row in _VECTORS])
@pytest.mark.parametrize("direction", ("encrypt", "decrypt"))
def test_additional_cipher_public_known_answer(
    disposable_objects: OwnedObjects,
    record_property: RecordProperty,
    name: str,
    vector_id: str,
    direction: Literal["encrypt", "decrypt"],
) -> None:
    session = disposable_objects.session
    mechanism, key_type, mode = _MODES[name]
    encrypt = direction == "encrypt"
    operation = "C_Encrypt" if encrypt else "C_Decrypt"
    row = public_vector_or_skip(
        lambda: _positive_vector(name, vector_id), record_property, operation, mechanism
    )
    plain = bytes.fromhex(row["plaintext_hex"])
    cipher = bytes.fromhex(row["ciphertext_hex"])
    tag = bytes.fromhex(row.get("tag_hex", ""))
    nonce = bytes.fromhex(row["params"]["iv_hex"])
    aad = bytes.fromhex(row["params"].get("aad_hex", ""))
    key_data = bytes.fromhex(row["key_hex"])
    if name == "aes_ccm":
        # CK_CCM_PARAMS.ulDataLen excludes the appended MAC on both sides.
        packed = mech_ccm(mechanism, nonce, data_len=len(plain), aad=aad or None, mac_len=len(tag))
    elif name == "aes_ctr":
        packed = mech_ctr(mechanism, bits=128, cb=nonce)
    elif name == "aes_cbc_pad":
        packed = mech_cbc_pad(mechanism, nonce)
    else:
        packed = mech_chacha20_poly1305(mechanism, nonce, aad=aad or None)

    obs = CryptoObservation(
        operation=operation,
        mechanism=mechanism,
        parameters={
            "check_method": "known_answer",
            "key_bits": len(key_data) * 8,
            "key_usage": direction,
            "mode": mode,
            "message_length": len(plain),
            "iv_length": len(nonce),
            "aad_length": len(aad),
            "tag_bits": len(tag) * 8,
            "output_buffer": "known_length_upper_bound",
        },
        oracle_id=f"bundled-{vector_id}",
        record_property=record_property,
        import_key_encoding="aes" if key_type == CKK_AES else "chacha20",
    )
    obs.no_operation_if_unadvertised(session)
    obj = obs.import_handle(
        disposable_objects,
        lambda: import_secret_key(
            session.raw,
            session.sh,
            key_type,
            key_data,
            {
                CKA_TOKEN: False,
                CKA_PRIVATE: False,
                CKA_SENSITIVE: True,
                CKA_EXTRACTABLE: False,
                CKA_ENCRYPT: encrypt,
                CKA_DECRYPT: not encrypt,
            },
        ),
    )
    joined = cipher + tag
    data, expected = (plain, joined) if encrypt else (joined, plain)
    run = encrypt_single if encrypt else decrypt_single
    try:
        actual = run(
            session.raw,
            session.sh,
            obj,
            mechanism,
            data,
            mech_param=packed,
            output_size_hint=max(len(plain), len(joined)),
        )
    except CkrAssertionError as exc:
        if not obs.refusal_if_measured(int(exc.rv), exc.operation or f"{operation}Init"):
            raise
        return
    obs.complete(comparison="match" if actual == expected else "mismatch")
