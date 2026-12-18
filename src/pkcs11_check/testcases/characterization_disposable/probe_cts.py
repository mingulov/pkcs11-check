"""Determine AES CBC-CS behavior from two independent exact KATs per key size."""

import pytest

from pkcs11_check.raw.pack import mech_bytes
from pkcs11_check.raw.recipes import encrypt_single, import_secret_key
from pkcs11_check.raw.rv import CkrAssertionError
from pkcs11_check.raw.types_std import (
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
