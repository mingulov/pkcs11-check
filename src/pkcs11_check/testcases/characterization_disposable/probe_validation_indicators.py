"""What the module reports about key operations, and separately about the keys they make."""

from collections.abc import Callable

import pytest
from cryptography.hazmat.decrepit.ciphers.algorithms import TripleDES
from cryptography.hazmat.primitives.ciphers import Cipher, modes

from pkcs11_check.core.loader import P11Module
from pkcs11_check.raw.recipes import (
    encrypt_single,
    gen_secret_key,
    import_secret_key,
    unwrap_key,
    wrap_key,
)
from pkcs11_check.raw.rv import CkrAssertionError
from pkcs11_check.raw.types_std import (
    CKA,
    CKA_CLASS,
    CKA_ENCRYPT,
    CKA_EXTRACTABLE,
    CKA_KEY_TYPE,
    CKA_PRIVATE,
    CKA_SENSITIVE,
    CKA_TOKEN,
    CKA_UNWRAP,
    CKA_VALUE_LEN,
    CKA_WRAP,
    CKK_AES,
    CKK_DES3,
    CKM,
    CKM_AES_ECB,
    CKM_AES_KEY_GEN,
    CKM_AES_KEY_WRAP,
    CKM_DES3_ECB,
    CKM_DES3_KEY_GEN,
    CKM_SHA256_KEY_DERIVATION,
    CKO_SECRET_KEY,
)
from pkcs11_check.testcases.characterization._measure import RecordProperty, not_attempted
from pkcs11_check.testcases.characterization._validation import (
    FLAGS_FUNCTION,
    ValidationIndicators,
)
from pkcs11_check.testcases.characterization_disposable import probe_key_workflows as workflows
from pkcs11_check.testcases.characterization_disposable._crypto import (
    CryptoObservation,
    OwnedObjects,
)
from pkcs11_check.testcases.characterization_disposable._crypto import (
    disposable_objects as disposable_objects,  # pytest fixture
)

# Public test keys. The same 16-byte target is wrapped by the AES and the DES3 case.
_DES3_KEK = bytes.fromhex("0123456789abcdef23456789abcdef01456789abcdef0123")
_TARGET = bytes.fromhex("00112233445566778899aabbccddeeff")
_SESSION_KEY = {CKA_TOKEN: False, CKA_PRIVATE: False}


def _wrap_with_des3_ecb(objects: OwnedObjects, record_property: RecordProperty) -> None:
    session = objects.session
    obs = CryptoObservation(
        operation="C_WrapKey",
        mechanism=CKM_DES3_ECB,
        parameters={
            "check_method": "independent_implementation",
            "key_bits": 192,
            "target_key_bits": 128,
            "key_usage": "wrap",
            "message_length": len(_TARGET),
            "key_encoding": "des3",
            "mechanism_parameters": "null",
            "output_buffer": "single_known_capacity",
        },
        oracle_id="host-des3-ecb-fixed-kek-and-public-test-target",
        record_property=record_property,
    )
    obs.no_operation_if_unadvertised(session)
    # Two public blocks of a compatibility check, not a mode for new data.
    host = Cipher(TripleDES(_DES3_KEK), modes.ECB()).encryptor()  # nosec B304 # nosec B305
    expected = host.update(_TARGET) + host.finalize()
    kek = obs.import_handle(
        objects,
        lambda: import_secret_key(
            session.raw,
            session.sh,
            CKK_DES3,
            _DES3_KEK,
            {**_SESSION_KEY, CKA_SENSITIVE: True, CKA_EXTRACTABLE: False, CKA_WRAP: True},
        ),
    )
    target = obs.import_handle(
        objects,
        lambda: import_secret_key(
            session.raw,
            session.sh,
            CKK_AES,
            _TARGET,
            {**_SESSION_KEY, CKA_SENSITIVE: False, CKA_EXTRACTABLE: True},
        ),
    )
    try:
        actual = wrap_key(
            session.raw, session.sh, kek, target, CKM_DES3_ECB, output_size_hint=len(expected)
        )
    except CkrAssertionError as exc:
        if not obs.refusal_if_measured(
            int(exc.rv), "C_WrapKey", extra_rejections=workflows._WRAP_REFUSALS
        ):
            raise
        return
    obs.complete(comparison="match" if actual == expected else "mismatch")


def _wrap_generated_key(
    objects: OwnedObjects,
    record_property: RecordProperty,
    mechanism: CKM,
    generate: CKM,
    encoding: str,
    bits: int,
) -> None:
    """Wrap and unwrap generated keys, for modules that refuse the import of a plain key.

    The unwrapped key must encrypt a public block as the wrapped one does. That is a check
    within the module, no known answer.
    """
    session = objects.session
    obs = CryptoObservation(
        operation="C_WrapKey",
        mechanism=mechanism,
        parameters={
            "check_method": "same_provider_round_trip",
            "key_bits": bits,
            "target_key_bits": 128,
            "key_usage": "wrap",
            "key_encoding": encoding,
            "mechanism_parameters": "null",
            "effect": "unwrapped-key-encrypts-alike",
        },
        oracle_id="generated-kek-and-target-aes-ecb-effect",
        record_property=record_property,
        call_shape="sequence",
    )
    for needed in (mechanism, generate, CKM_AES_KEY_GEN, CKM_AES_ECB):
        obs.require_mechanism(session, needed)
    usage = {CKA_ENCRYPT: True, CKA_SENSITIVE: True}
    kek_values: dict[CKA, bool | int] = {
        **_SESSION_KEY,
        CKA_SENSITIVE: True,
        CKA_WRAP: True,
        CKA_UNWRAP: True,
    }
    if generate == CKM_AES_KEY_GEN:
        kek_values[CKA_VALUE_LEN] = bits // 8
    stage = "C_GenerateKey"
    try:
        kek = objects.add(lambda: gen_secret_key(session.raw, session.sh, generate, kek_values))
        target_values = {**_SESSION_KEY, **usage, CKA_VALUE_LEN: 16, CKA_EXTRACTABLE: True}
        target = objects.add(
            lambda: gen_secret_key(session.raw, session.sh, CKM_AES_KEY_GEN, target_values)
        )
        stage = "C_WrapKey"
        wrapped = wrap_key(session.raw, session.sh, kek, target, mechanism)
    except CkrAssertionError as exc:
        if not obs.refusal_if_measured(
            int(exc.rv), stage, extra_rejections=workflows._WRAP_REFUSALS
        ):
            raise
        return
    template = {**_SESSION_KEY, **usage, CKA_CLASS: CKO_SECRET_KEY, CKA_KEY_TYPE: CKK_AES}
    stage = "C_UnwrapKey"
    try:
        copy = objects.add(
            lambda: unwrap_key(session.raw, session.sh, kek, wrapped, mechanism, template)
        )
        stage = "C_Encrypt"
        first, second = (
            encrypt_single(session.raw, session.sh, key, CKM_AES_ECB, _TARGET, output_size_hint=16)
            for key in (target, copy)
        )
    except CkrAssertionError as exc:
        obs.effect_error(exc, stage, 1)
        return
    obs.complete(
        comparison="match" if first == second else "mismatch",
        facts={"completed_steps": 2},
        stage="C_Encrypt",
    )


type _Recipe = Callable[[OwnedObjects, RecordProperty], None]
_CASES: dict[str, tuple[str, CKM, _Recipe]] = {
    "generate-aes": (
        "C_GenerateKey",
        CKM_AES_KEY_GEN,
        lambda objects, record: workflows.test_aes_session_keygen_and_readback_public_attributes(
            objects, record, 128
        ),
    ),
    "derive-sha256": (
        "C_DeriveKey",
        CKM_SHA256_KEY_DERIVATION,
        workflows.test_sha256_derive_full_width_and_use_nonextractable_result,
    ),
    "unwrap-aes-key-wrap": (
        "C_UnwrapKey",
        CKM_AES_KEY_WRAP,
        workflows.test_aes_unwrap_external_rfc3394_and_use_nonextractable_result,
    ),
    "wrap-aes-key-wrap": (
        "C_WrapKey",
        CKM_AES_KEY_WRAP,
        workflows.test_aes_wrap_external_rfc3394_answer,
    ),
    "wrap-des3-ecb": ("C_WrapKey", CKM_DES3_ECB, _wrap_with_des3_ecb),
    "generated-aes-key-wrap": (
        "C_WrapKey",
        CKM_AES_KEY_WRAP,
        lambda objects, record: _wrap_generated_key(
            objects, record, CKM_AES_KEY_WRAP, CKM_AES_KEY_GEN, "aes", 128
        ),
    ),
    "generated-des3-ecb": (
        "C_WrapKey",
        CKM_DES3_ECB,
        lambda objects, record: _wrap_generated_key(
            objects, record, CKM_DES3_ECB, CKM_DES3_KEY_GEN, "des3", 192
        ),
    ),
}


@pytest.mark.parametrize("case", _CASES)
def test_key_operation_validation_indicator(
    disposable_objects: OwnedObjects,
    p11_module: P11Module,
    record_property: RecordProperty,
    case: str,
) -> None:
    """Run a known key recipe; imports, the operation and new keys each get their indicator."""
    operation, mechanism, recipe = _CASES[case]
    session = disposable_objects.session
    indicators = ValidationIndicators(session, p11_module, record_property)
    if not indicators.offered:
        not_attempted(
            record_property,
            operation,
            mechanism,
            "single",
            "function_entry_point_unavailable",
            FLAGS_FUNCTION,
        )
    disposable_objects.session = indicators.watched()
    try:
        recipe(disposable_objects, record_property)
    finally:
        # The clean-up of the fixture knows its own guarded session only.
        disposable_objects.session = session
