"""Independent exact AES CBC-CS controls for the two cipher directions."""

import pytest

from pkcs11_check.raw.pack import mech_bytes
from pkcs11_check.raw.recipes import encrypt_single, import_secret_key
from pkcs11_check.raw.rv import CkrAssertionError
from pkcs11_check.raw.types_std import (
    CKA_DECRYPT,
    CKA_ENCRYPT,
    CKA_EXTRACTABLE,
    CKA_PRIVATE,
    CKA_SENSITIVE,
    CKA_TOKEN,
    CKK_AES,
    CKM_AES_CTS,
)
from pkcs11_check.testcases.acvp.aes.base_cts import (
    _CTS_ORACLE_CASES,
    _CTS_ORACLE_IV,
    _CTS_ORACLE_PLAINTEXT_ALIGNED,
    _CTS_ORACLE_PLAINTEXT_UNALIGNED,
)
from pkcs11_check.testcases.characterization._measure import PublicFields, RecordProperty
from pkcs11_check.testcases.characterization_disposable._cipher import cipher_once
from pkcs11_check.testcases.characterization_disposable._crypto import (
    CryptoObservation,
    OwnedObjects,
)
from pkcs11_check.testcases.characterization_disposable._crypto import (
    disposable_objects as disposable_objects,  # pytest fixture
)

_STEPS = (_CTS_ORACLE_PLAINTEXT_ALIGNED, _CTS_ORACLE_PLAINTEXT_UNALIGNED)
_BITS = {"1": 1, "2": 2, "3": 4}
_UNIQUE_VARIANT = {1: "CS1", 2: "CS2", 4: "CS3"}
# SP 800-38A Addendum: CS1/CS2 share the aligned input; CS2/CS3 share the
# unaligned input. Each unique fixture is used once for a given key width.
_DECRYPT_INPUTS = {
    "aligned-cs1-cs2": (0, "1"),
    "aligned-cs3": (0, "3"),
    "unaligned-cs1": (1, "1"),
    "unaligned-cs2-cs3": (1, "2"),
}


@pytest.mark.parametrize("key_bits", (128, 192, 256))
def test_aes_cts_variant(
    disposable_objects: OwnedObjects, record_property: RecordProperty, key_bits: int
) -> None:
    """Two separate encryptions, same exact imported AES width; no fallback width."""
    s = disposable_objects.session
    obs = CryptoObservation(
        operation="C_Encrypt",
        mechanism=CKM_AES_CTS,
        parameters={
            "key_bits": key_bits,
            "key_usage": "encrypt",
            "iv_length": len(_CTS_ORACLE_IV),
            "check_method": "known_answer",
            "cts_lengths": [len(p) for p in _STEPS],
            "output_buffer": "single_known_capacity",
        },
        oracle_id=f"sp80038a-cs-paired-{key_bits}",
        record_property=record_property,
        import_key_encoding="aes",
        call_shape="sequence",
    )
    obs.no_operation_if_unadvertised(s)
    key, oracle = _CTS_ORACLE_CASES[key_bits]
    obj = obs.import_handle(
        disposable_objects,
        lambda: import_secret_key(
            s.raw,
            s.sh,
            CKK_AES,
            key,
            {
                CKA_TOKEN: False,
                CKA_PRIVATE: False,
                CKA_SENSITIVE: True,
                CKA_EXTRACTABLE: False,
                CKA_ENCRYPT: True,
            },
        ),
    )

    facts: PublicFields = {"cts_variant": "unknown", "completed_steps": 0}
    masks = []
    for index, (shape, plaintext) in enumerate(zip(("aligned", "unaligned"), _STEPS, strict=True)):
        try:
            actual = encrypt_single(
                s.raw,
                s.sh,
                obj,
                CKM_AES_CTS,
                plaintext,
                mech_param=mech_bytes(CKM_AES_CTS, _CTS_ORACLE_IV),
                output_size_hint=len(plaintext),
            )
        except CkrAssertionError as exc:
            if not obs.refusal_if_measured(
                int(exc.rv), exc.operation or "C_EncryptInit", facts=facts
            ):
                raise
            return
        mask = sum(
            _BITS[variant] for variant, expected in oracle.items() if expected[index] == actual
        )
        facts[f"cts_{shape}_mask"] = mask
        facts["completed_steps"] = index + 1
        masks.append(mask)

    shared = masks[0] & masks[1]
    facts["cts_variant"] = _UNIQUE_VARIANT.get(shared, "unknown")
    obs.complete(comparison="match" if shared in _UNIQUE_VARIANT else "mismatch", facts=facts)


@pytest.mark.parametrize("key_bits", (128, 192, 256))
@pytest.mark.parametrize("layout", tuple(_DECRYPT_INPUTS))
def test_aes_cts_decrypt_known_answer(
    disposable_objects: OwnedObjects, record_property: RecordProperty, key_bits: int, layout: str
) -> None:
    """Decrypt exact fixed ciphertext with a fresh case-owned AES key."""
    s = disposable_objects.session
    index, variant = _DECRYPT_INPUTS[layout]
    key, oracle = _CTS_ORACLE_CASES[key_bits]
    expected = _STEPS[index]
    obs = CryptoObservation(
        operation="C_Decrypt",
        mechanism=CKM_AES_CTS,
        parameters={
            "check_method": "known_answer",
            "key_bits": key_bits,
            "key_usage": "decrypt",
            "mode": layout,
            "message_length": len(expected),
            "iv_length": len(_CTS_ORACLE_IV),
            "output_buffer": "single_known_capacity",
            "output_capacity": len(expected),
        },
        oracle_id=f"sp80038a-cs-decrypt-{key_bits}-{layout}",
        record_property=record_property,
        import_key_encoding="aes",
    )
    obs.no_operation_if_unadvertised(s)
    obs.require_functions(s, "C_CreateObject", "C_DestroyObject", "C_DecryptInit", "C_Decrypt")
    obj = obs.import_handle(
        disposable_objects,
        lambda: import_secret_key(
            s.raw,
            s.sh,
            CKK_AES,
            key,
            {
                CKA_TOKEN: False,
                CKA_PRIVATE: False,
                CKA_SENSITIVE: True,
                CKA_EXTRACTABLE: False,
                CKA_DECRYPT: True,
            },
        ),
    )
    cipher_once(
        s,
        obs,
        obj,
        mech_bytes(CKM_AES_CTS, _CTS_ORACLE_IV),
        oracle[variant][index],
        len(expected),
        lambda result: result == expected,
    )
