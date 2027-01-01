"""The template of an AES key that is unwrapped does not name CKA_VALUE_LEN.

The wrapped value fixes the length, and some modules refuse the attribute with
CKR_ATTRIBUTE_READ_ONLY. A test about something else then ends at that refusal and proves nothing.
"""

from __future__ import annotations

import ast
from pathlib import Path

import pkcs11_check.testcases

_ROOT = Path(pkcs11_check.testcases.__path__[0])

#: Functions with an unwrap where the attribute has another purpose.
_ALLOWED = {
    # The length itself is the subject.
    ("_probes/arithmetic_overflow.py", "_run_template_count_overflow"),
    ("_probes/secret_key_value_len.py", "_run_aes_ecb_unwrap"),
    ("security/test_unwrap_padding_oracle.py", "_unwrap"),
    ("security/test_unwrapped_key_size.py", "unwrap"),
    ("test_authenticated_wrap_rules.py", "test_template_with_another_length"),
    # Raw RSA only: the block does not say how long the key is (v3.2, 6.1.12).
    ("test_wrap_with_another_implementation.py", "_unwrap"),
    ("_key_pair_refusals.py", "start"),
    # A second attempt, after a refusal without it.
    ("_aes_operability.py", "kw_unwrap_operability"),
    ("_aes_operability.py", "probe"),
    ("conftest.py", "unwrap_key_for_mechanism_roundtrip"),
    ("wycheproof/test_wycheproof_aes.py", "_unwrap_aes_kw_adaptive"),
    # For the generation or derivation of a key, or read from the unwrapped one.
    ("characterization_disposable/probe_validation_indicators.py", "_wrap_generated_key"),
    ("security/test_tookan.py", "test_unwrap_aes_as_des3_rejected"),
    ("test_access_levels.py", "_key_maker"),
    ("test_key_sizes.py", "test_unwrapped_key_tells_its_length"),
    ("test_misused_keys.py", "send"),
}


def _called(node: ast.Call) -> str:
    return getattr(node.func, "id", "") or getattr(node.func, "attr", "")


def _names_the_length(function: ast.FunctionDef) -> bool:
    nodes = list(ast.walk(function))
    return any(isinstance(n, ast.Call) and "unwrap" in _called(n).lower() for n in nodes) and any(
        isinstance(n, ast.Name) and n.id == "CKA_VALUE_LEN" for n in nodes
    )


def test_no_other_unwrap_names_the_length() -> None:
    found = {
        (path.relative_to(_ROOT).as_posix(), node.name)
        for path in _ROOT.rglob("*.py")
        for node in ast.walk(ast.parse(path.read_text(encoding="utf-8")))
        if isinstance(node, ast.FunctionDef) and _names_the_length(node)
    }
    assert sorted(found - _ALLOWED) == []
    assert sorted(_ALLOWED - found) == []


def test_a_derived_des_key_has_no_length_in_its_template() -> None:
    """Its type fixes the length. DES keys have no CKA_VALUE_LEN, and SoftHSM refuses it there."""
    from pkcs11_check.raw.types_std import CKA_VALUE_LEN, CKK_AES, CKK_DES3
    from pkcs11_check.testcases.test_misc_kdf import _des_child_attrs

    assert CKA_VALUE_LEN not in _des_child_attrs(CKK_DES3, 24)
    assert _des_child_attrs(CKK_AES, 16)[CKA_VALUE_LEN] == 16
