"""Tests whose subject is not AES-ECB take their cipher from ``_block_cipher``."""

from __future__ import annotations

import ast
from pathlib import Path

import pytest

import pkcs11_check.testcases

_TESTCASES = Path(pkcs11_check.testcases.__file__).parent

_CONVERTED = {
    "ckr/test_ckr_decrypt.py": ["TestDecryptDataErrors.test_key_function_not_permitted"],
    "ckr/test_ckr_encrypt.py": [
        "TestEncryptInitErrors.test_key_function_not_permitted",
        "TestEncryptInitErrors.test_key_type_inconsistent",
        "TestEncryptDataErrors.test_key_size_range",
    ],
    "_probes/ckr_raw_attrs.py": ["_encrypt", "_decrypt"],
    "test_key_usage_policy.py": [
        "TestAESKeyUsagePolicy.test_decrypt_only_key_cannot_encrypt",
        "TestAESKeyUsagePolicy.test_sign_only_key_cannot_encrypt",
    ],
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
