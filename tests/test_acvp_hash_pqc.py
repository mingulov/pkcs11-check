"""The tests with NIST signatures over a hashed message fail for a module that decides wrongly."""

from __future__ import annotations

import dataclasses
from types import SimpleNamespace
from typing import Any

import pytest

from pkcs11_check.raw.types_std import CKK_SLH_DSA, CKM_HASH_SLH_DSA_SHA256
from pkcs11_check.testcases.acvp import acvp_loader

_ROW = {
    "tcId": 1,
    "hashAlg": "SHA2-256",
    "pk": "01",
    "message": "02",
    "context": "0304",
    "signature": "05",
}


@pytest.fixture
def module(monkeypatch: pytest.MonkeyPatch) -> Any:
    """The test module, with a module that takes every verification of a test as ``answer``."""
    monkeypatch.setattr(acvp_loader, "ACVP_AVAILABLE", True)
    from pkcs11_check.testcases.acvp import test_acvp_hash_pqc as tested

    monkeypatch.setattr(tested, "import_pqc_public_key", lambda *_args, **_kwargs: 5)
    monkeypatch.setattr(tested, "destroy_quietly", lambda *_args: None)
    monkeypatch.setattr(tested, "skip_unless_mechanism_flag", lambda *_args: None)
    return tested


def _rows(module: Any, monkeypatch: pytest.MonkeyPatch, *, external: bool = True) -> list[Any]:
    group = {
        "parameterSet": "SLH-DSA-SHA2-128s",
        "preHash": "preHash",
        "signatureInterface": "external" if external else "internal",
    }
    vector = {"group": group, "input": _ROW, "expected": {"testPassed": True}}
    rows: list[Any] = module._hashed([vector])
    return rows


@pytest.mark.parametrize("answer", [{}, {"testPassed": "false"}])
def test_a_signature_without_a_clear_answer_is_refused(
    module: Any, monkeypatch: pytest.MonkeyPatch, answer: dict[str, Any]
) -> None:
    group = {
        "parameterSet": "SLH-DSA-SHA2-128s",
        "preHash": "preHash",
        "signatureInterface": "external",
    }
    with pytest.raises(ValueError, match="tcId=1 requires a boolean testPassed"):
        module._hashed([{"group": group, "input": _ROW, "expected": answer}])


def test_only_the_external_interface_is_taken(module: Any, monkeypatch: pytest.MonkeyPatch) -> None:
    assert _rows(module, monkeypatch, external=False) == []
    (row,) = _rows(module, monkeypatch)
    assert (row.key_type, row.mechanism) == (CKK_SLH_DSA, CKM_HASH_SLH_DSA_SHA256)
    assert (row.message, row.context, row.signature) == (b"\2", b"\3\4", b"\5")


@pytest.mark.parametrize("name", ["valid", "wrong", "other context", "digest"])
@pytest.mark.parametrize("answer", [True, False])
def test_the_answer_of_the_module_decides(
    module: Any, monkeypatch: pytest.MonkeyPatch, name: str, answer: bool
) -> None:
    (row,) = _rows(module, monkeypatch)
    monkeypatch.setattr(module, "verify_single", lambda *_args, **_kwargs: answer)
    session = SimpleNamespace(raw=None, sh=1, has_mechanism=lambda _name: True)

    def run() -> None:
        if name == "digest":
            module.test_a_digest_verifies_like_its_message(session, row)
        elif name == "other context":
            module.test_a_signature_is_wrong_under_another_context(session, row, "no context")
        else:
            changed = dataclasses.replace(row, valid=name == "valid")
            module.test_hash_slh_dsa_verifies(session, changed)

    if answer is (name in ("valid", "digest")):
        run()
        return
    with pytest.raises(pytest.fail.Exception):
        run()
