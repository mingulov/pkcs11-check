"""Measure an independent public AES effect after a successful owned-key producer."""

from typing import Literal

from cryptography.exceptions import UnsupportedAlgorithm
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

from pkcs11_check.raw import types_std as ck
from pkcs11_check.raw.pack import mech_simple
from pkcs11_check.testcases.characterization._inventory import read_metadata
from pkcs11_check.testcases.characterization._measure import (
    PublicFields,
    fail_measurement,
)
from pkcs11_check.testcases.characterization_disposable._cipher import cipher_once
from pkcs11_check.testcases.characterization_disposable._crypto import (
    CryptoObservation,
    OwnedObjects,
)

_BLOCK = bytes(range(16))


def measure_produced_aes_effect(
    objects: OwnedObjects,
    producer: CryptoObservation,
    key: int,
    expected_key: bytes,
    *,
    check_method: Literal[
        "known_answer", "independent_implementation"
    ] = "independent_implementation",
    facts: PublicFields | None = None,
) -> None:
    """Preserve the producer's return, and name the effect's actual mechanism and stage."""
    session = objects.session
    available = session.raw.available_function_names()
    prefix: PublicFields = {**(facts or {}), "completed_steps": 1}
    if not session.has_mechanism("CKM_AES_ECB"):
        prefix["effect"] = "mechanism-not-advertised"
    elif not {"C_GetMechanismInfo", "C_EncryptInit", "C_Encrypt"}.issubset(available):
        prefix["effect"] = "function-unavailable"
    if "effect" in prefix:
        producer.complete(comparison="not_applicable", facts=prefix)
        return
    info = read_metadata(session, ck.CKM_AES_ECB)
    if info["ckrs"][-1] != ck.CKR_OK:
        producer.complete(
            comparison="not_applicable", facts={**prefix, "effect": "flags-unavailable"}
        )
        fail_measurement(
            producer.record_property, "C_GetMechanismInfo", info["ckrs"][-1], ck.CKM_AES_ECB
        )
    if "flags" not in info or not info["flags"] & ck.CKF_ENCRYPT:
        reason = "flag-not-advertised" if "flags" in info else "flags-unproven"
        producer.complete(comparison="not_applicable", facts={**prefix, "effect": reason})
        return
    try:
        # A fixed public reference block, not a mode used for general encryption.
        cipher = Cipher(algorithms.AES(expected_key), modes.ECB()).encryptor()  # nosec B305
        reference = cipher.update(_BLOCK) + cipher.finalize()
    except UnsupportedAlgorithm:
        producer.complete(
            comparison="not_applicable", facts={**prefix, "effect": "host-oracle-unavailable"}
        )
        return
    producer.complete(comparison="not_applicable", facts=prefix)
    # Copy the original public recipe, so the consuming measurement cannot
    # compare with an AES control from a different producer or input shape.
    parameters: PublicFields = {
        **producer.parameters,
        "check_method": check_method,
        "key_bits": 8 * len(expected_key),
        "key_type": "CKK_AES",
        "key_usage": "produced-key-encrypt",
        "key_encoding": "aes",
        "input_form": f"{producer.operation}.{producer.mechanism}",
        "message_length": len(_BLOCK),
        "output_capacity": len(reference),
        "output_buffer": "single-known-capacity",
        "mechanism_parameters": "null",
    }
    effect = CryptoObservation(
        operation="C_Encrypt",
        mechanism=ck.CKM_AES_ECB,
        parameters=parameters,
        oracle_id=producer.oracle_id,
        record_property=producer.record_property,
    )
    cipher_once(
        session,
        effect,
        key,
        mech_simple(effect.mechanism),
        _BLOCK,
        len(reference),
        lambda actual: actual == reference,
    )
