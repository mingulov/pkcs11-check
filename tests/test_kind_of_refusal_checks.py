"""An accepted wrong key or wrong signature has the same severity in every test."""

from __future__ import annotations

import ast
from pathlib import Path

import pkcs11_check

TESTCASES = Path(pkcs11_check.__file__).parent / "testcases"
CHECKS = {"classify_refusal", "classify_negative_rv", "reject_or_classify"}
#: A test that expects one of these gives the module a key of a wrong type or a wrong signature.
WRONG_KEY_OR_SIGNATURE = (
    "KEY_TYPE_INCONSISTENT",
    "WRONG_KEY_TYPE",
    "CKR_SIGNATURE_INVALID",
    "SIGNATURE_REJECT",
)


def test_checks_of_a_wrong_key_or_signature_name_their_kind() -> None:
    """Without a kind CKR_OK would only be HIGH; as in the other tests it has to be CRITICAL."""
    missing = []
    for path in sorted(TESTCASES.rglob("*.py")):
        for call in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
            if not isinstance(call, ast.Call) or len(call.args) < 2:
                continue
            if ast.unparse(call.func).rpartition(".")[2] not in CHECKS:
                continue
            expected = ast.unparse(call.args[1])
            if any(name in expected for name in WRONG_KEY_OR_SIGNATURE):
                if not any(keyword.arg == "kind" for keyword in call.keywords):
                    missing.append(f"{path.relative_to(TESTCASES).as_posix()}:{call.lineno}")
    assert not missing, "\n".join(missing)
