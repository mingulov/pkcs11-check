"""An object that was created is never reported as "refused" when a search misses it."""

from __future__ import annotations

from types import SimpleNamespace
from typing import Any

import pytest
from pydantic import SecretStr

from pkcs11_check import classification as C  # noqa: N812
from pkcs11_check.raw.rv import CkrAssertionError
from pkcs11_check.raw.types_std import (
    CKA_PRIVATE,
    CKR_OBJECT_HANDLE_INVALID,
    CKR_USER_NOT_LOGGED_IN,
)
from pkcs11_check.testcases.security import test_public_session_private_creation as subject
from tests._skip_assert import assert_runs, assert_xfails

NO_SKIP_OR_XFAIL = True

_CREATED = 7
_CASES = [
    ("test_public_cannot_copy_to_private_object", "copy_object"),
    ("test_public_cannot_derive_private_hkdf_key", "derive_key"),
]


class _Module:
    """What the test asks for: the created object has handle 7."""

    def __init__(self, monkeypatch: pytest.MonkeyPatch, change: str) -> None:
        self.found: list[int] = [_CREATED]
        self.private = False
        self.refusal = int(CKR_USER_NOT_LOGGED_IN)
        self.used: list[int] = []
        self.destroyed: list[int] = []

        def refuse(_raw: Any, _sh: int, source: int, *_a: Any, **_k: Any) -> int:
            self.used.append(source)
            raise CkrAssertionError("refused", self.refusal, "C_CopyObject")

        def find(*_a: Any, known: Any = (), **_k: Any) -> list[int]:
            return self.found

        monkeypatch.setattr(subject, "create_object", lambda *_a, **_k: _CREATED)
        monkeypatch.setattr(subject, "gen_aes_key_or_xfail", lambda *_a, **_k: _CREATED)
        monkeypatch.setattr(subject, "make_hkdf_base", lambda *_a, **_k: _CREATED)
        monkeypatch.setattr(subject, "find_objects", find)
        monkeypatch.setattr(subject, change, refuse)
        monkeypatch.setattr(
            subject, "read_attributes", lambda *_a, **_k: {CKA_PRIVATE: self.private}
        )
        monkeypatch.setattr(subject, "_establish_public_session", lambda *_a, **_k: (2, b"1234"))
        monkeypatch.setattr(subject, "_login_user_raw", lambda *_a: None)
        monkeypatch.setattr(subject, "_cleanup_label", lambda *_a: None)
        monkeypatch.setattr(subject, "close_session_quietly", lambda *_a: None)
        monkeypatch.setattr(
            subject, "destroy_quietly", lambda _raw, _sh, handle: self.destroyed.append(handle)
        )


def _run(name: str) -> None:
    C.clear()
    rs = SimpleNamespace(raw=object(), sh=1, has_mechanism=lambda _n: True)
    method = getattr(subject.TestPublicSessionPrivateCreation(), name)
    assert_runs(method, rs, SimpleNamespace(pin=SecretStr("1234")))


@pytest.mark.parametrize(("name", "change"), _CASES)
def test_correct_module_passes(name: str, change: str, monkeypatch: pytest.MonkeyPatch) -> None:
    module = _Module(monkeypatch, change)
    _run(name)
    assert module.used == [_CREATED]
    assert C.get_records() == []


@pytest.mark.parametrize(("name", "change"), _CASES)
def test_missed_public_object_is_a_finding_and_the_test_still_runs(
    name: str, change: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    module = _Module(monkeypatch, change)
    module.found = []
    with pytest.raises(pytest.fail.Exception, match="C_FindObjects"):
        _run(name)
    assert module.used == [_CREATED]
    assert module.destroyed == [_CREATED]
    (record,) = C.get_records()
    assert (record.reason, record.kind) == ("self_contradiction", "lifecycle")
    assert "refused" not in (record.summary or "")


@pytest.mark.parametrize(("name", "change"), _CASES)
def test_object_that_the_module_made_private_is_no_search_finding(
    name: str, change: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    module = _Module(monkeypatch, change)
    module.found, module.private = [], True
    _run(name)
    assert module.used == [_CREATED]
    assert C.get_records() == []


def test_search_finding_outweighs_an_expected_failure(monkeypatch: pytest.MonkeyPatch) -> None:
    module = _Module(monkeypatch, "copy_object")
    module.refusal = int(CKR_OBJECT_HANDLE_INVALID)
    rs = SimpleNamespace(raw=object(), sh=1, has_mechanism=lambda _n: True)
    test = subject.TestPublicSessionPrivateCreation().test_public_cannot_copy_to_private_object
    config = SimpleNamespace(pin=SecretStr("1234"))
    assert_xfails(test, rs, config)
    module.found = []
    with pytest.raises(pytest.fail.Exception, match="C_FindObjects"):
        assert_runs(test, rs, config)
