"""Tests whose subject is not AES-ECB take their cipher from ``_block_cipher``."""

from __future__ import annotations

import ast
from pathlib import Path

import pytest

import pkcs11_check.testcases

_TESTCASES = Path(pkcs11_check.testcases.__file__).parent

_CONVERTED = {
    "ckr/test_ckr_decrypt.py": [
        "TestDecryptDataErrors.test_key_handle_invalid",
        "TestDecryptDataErrors.test_key_function_not_permitted",
    ],
    "ckr/test_ckr_encrypt.py": [
        "TestEncryptDataErrors.test_empty_data",
        "TestEncryptInitErrors.test_key_function_not_permitted",
        "TestEncryptInitErrors.test_key_type_inconsistent",
        "TestEncryptDataErrors.test_key_size_range",
    ],
    "_probes/ckr_raw_attrs.py": ["_encrypt", "_decrypt"],
    "test_key_usage_policy.py": [
        "TestAESKeyUsagePolicy.test_encrypt_only_key_cannot_decrypt",
        "TestAESKeyUsagePolicy.test_full_capabilities_key",
        "TestAESKeyUsagePolicy.test_decrypt_only_key_cannot_encrypt",
        "TestAESKeyUsagePolicy.test_sign_only_key_cannot_encrypt",
    ],
    "ckr/test_ckr_dual.py": [
        "TestOperationStateWrapper.test_encrypt_twice_succeeds",
        "TestOperationStateWrapper.test_sign_then_encrypt",
    ],
    "test_dh_key_agreement.py": ["TestDHKeyAgreement.test_dh_derived_key_encrypts"],
    "test_mech_lifecycle.py": [
        "TestAESWrapUnwrapUse.test_aes_wrap_roundtrip",
        "TestBatchAESKeys.test_batch_keygen_encrypt_destroy",
        "TestExportReimportAES.test_export_reimport_aes_roundtrip",
        "TestRSAOAEPWrapLifecycle.test_rsa_oaep_wrap_aes_roundtrip",
    ],
    "test_mech_negative.py": [
        "TestMissingPermission.test_encrypt_without_flag",
        "TestMissingPermission.test_decrypt_without_flag",
    ],
    "test_mech_state.py": [
        "TestEncryptState.test_encrypt_without_init",
        "TestEncryptState.test_encrypt_final_without_init",
        "TestEncryptState.test_double_encrypt_init",
        "TestDecryptState.test_decrypt_without_init",
        "TestDecryptState.test_decrypt_final_without_init",
        "TestMultiPartCrossSession.test_encrypt_update_from_other_session",
        "TestZeroDataFinal.test_encrypt_final_no_update",
    ],
    "test_mech_wrap.py": [
        "TestMechWrapRoundtrip.test_wrap_unwrap_aes_key",
        "TestMechWrapRoundtrip.test_aes_key_wrap_explicit_iv_roundtrip",
    ],
    "test_metamorphic.py": [
        "TestCopyEquivalence.test_copy_produces_same_ciphertext",
        "TestCopyEquivalence.test_copy_can_decrypt_original",
        "TestDeterminismInvariants.test_different_keys_different_ciphertext",
    ],
    "test_multipart.py": ["_aes_key_for_multipart_smoke"],
    "test_rsa_key_wrapping.py": ["TestWrappedKeyUsability.test_unwrapped_key_encrypts"],
    "test_stateful.py": ["test_pkcs11_stateful", "test_generate_use_destroy_cycle"],
    "test_tool_templates.py": ["TestDefaultToolTemplates.test_pkcs11_tool_aes_defaults"],
}


def _source(path: str, name: str) -> str:
    source = (_TESTCASES / path).read_text(encoding="utf-8")
    body = ast.parse(source).body
    owner, _, function = name.rpartition(".")
    if owner:
        body = next(n for n in body if isinstance(n, ast.ClassDef) and n.name == owner).body
    node = next(n for n in body if isinstance(n, ast.FunctionDef) and n.name == function)
    return ast.get_source_segment(source, node) or ""


@pytest.mark.parametrize(
    ("path", "name"), [(path, name) for path, names in _CONVERTED.items() for name in names]
)
def test_the_cipher_comes_from_the_shared_choice(path: str, name: str) -> None:
    source = _source(path, name)
    assert "CKM_AES_ECB" not in source and 'has_mechanism("AES_ECB")' not in source
    assert "cipher" in source
