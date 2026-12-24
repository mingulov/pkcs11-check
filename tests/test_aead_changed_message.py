"""A refused changed message says something only if the key takes the unchanged one."""

from __future__ import annotations

from types import SimpleNamespace
from typing import Any

import pytest

from pkcs11_check import classification
from pkcs11_check.raw import types_std as ck
from pkcs11_check.raw.rv import CkrAssertionError
from pkcs11_check.testcases import test_aead


@pytest.fixture(autouse=True)
def _clean() -> None:
    classification.clear()


def _run(monkeypatch: pytest.MonkeyPatch, name: str, answers: list[int]) -> int:
    """Run test ``name`` on a module that answers so. Returns the number of decryptions."""
    asked: list[int] = []

    def decrypt(*_args: Any, **_kwargs: Any) -> bytes:
        rv = answers[len(asked)]
        asked.append(rv)
        if rv != ck.CKR_OK:
            raise CkrAssertionError("refused", rv, "C_DecryptInit")
        return b""

    monkeypatch.setattr(test_aead, "decrypt_single", decrypt)
    monkeypatch.setattr(test_aead, "import_secret_key_negotiated", lambda *_a, **_k: 7)
    monkeypatch.setattr(test_aead, "destroy_quietly", lambda *_a: None)
    rs = SimpleNamespace(raw=None, sh=1, has_mechanism=lambda _name: True)
    getattr(test_aead.TestAESGCMCrossVerify(), name)(rs)
    return len(asked)


both = pytest.mark.parametrize(
    "name",
    ["test_gcm_tampered_tag_rejected", "test_gcm_wrong_aad_rejected"],
)


@both
@pytest.mark.parametrize("refusal", [ck.CKR_AEAD_DECRYPT_FAILED, ck.CKR_ENCRYPTED_DATA_INVALID])
def test_a_code_about_the_data_needs_the_control_too(
    monkeypatch: pytest.MonkeyPatch, name: str, refusal: int
) -> None:
    assert _run(monkeypatch, name, [refusal, ck.CKR_OK]) == 2


@both
def test_a_module_that_refuses_everything_does_not_pass(
    monkeypatch: pytest.MonkeyPatch, name: str
) -> None:
    with pytest.raises(pytest.xfail.Exception):
        _run(monkeypatch, name, [ck.CKR_ENCRYPTED_DATA_INVALID] * 2)
    (record,) = classification.get_records()
    assert record.reason == "not_operational"


@both
def test_another_code_counts_if_the_unchanged_message_is_taken(
    monkeypatch: pytest.MonkeyPatch, name: str
) -> None:
    assert _run(monkeypatch, name, [ck.CKR_FUNCTION_FAILED, ck.CKR_OK]) == 2


@both
def test_a_key_that_may_not_decrypt_proves_nothing(
    monkeypatch: pytest.MonkeyPatch, name: str
) -> None:
    with pytest.raises(pytest.xfail.Exception):
        _run(monkeypatch, name, [ck.CKR_KEY_FUNCTION_NOT_PERMITTED] * 2)
    (record,) = classification.get_records()
    assert (record.reason, record.operation) == ("not_operational", "C_DecryptInit")


@both
def test_an_accepted_changed_message_still_fails(
    monkeypatch: pytest.MonkeyPatch, name: str
) -> None:
    with pytest.raises(pytest.fail.Exception, match=r"C_Decrypt \(CKM_AES_GCM\) accepted"):
        _run(monkeypatch, name, [ck.CKR_OK])
