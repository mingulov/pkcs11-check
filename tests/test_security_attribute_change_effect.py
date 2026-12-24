"""A change of a protective attribute is judged by the attribute, not by the return code."""

from __future__ import annotations

from types import SimpleNamespace
from typing import Any

import pytest

from pkcs11_check import classification
from pkcs11_check.raw.rv import CkrAssertionError
from pkcs11_check.raw.types_std import (
    CKA_EXTRACTABLE,
    CKA_SENSITIVE,
    CKR_ATTRIBUTE_READ_ONLY,
    CKR_FUNCTION_FAILED,
)
from pkcs11_check.testcases import _copy_mutability
from pkcs11_check.testcases.security import test_api_security as subject
from tests._skip_assert import assert_runs, assert_xfails

NO_SKIP_OR_XFAIL = True

_CASES = [
    ("test_extractable_cannot_be_set_true", int(CKA_EXTRACTABLE), True),
    ("test_sensitive_cannot_be_set_false", int(CKA_SENSITIVE), False),
]


def _prepare(monkeypatch: pytest.MonkeyPatch, read: Any, set_rv: int = 0) -> None:
    def set_attributes(*_a: Any) -> None:
        if set_rv:
            raise CkrAssertionError("refused", set_rv, "C_SetAttributeValue")

    def read_attributes(*_a: Any) -> dict[int, Any]:
        if isinstance(read, Exception):
            raise read
        assert read is not None, "nothing to read back"
        return dict(read)

    classification.clear()
    monkeypatch.setattr(subject, "_gen_api_security_aes_key", lambda *_a, **_k: 5)
    monkeypatch.setattr(subject, "set_attributes", set_attributes)
    monkeypatch.setattr(subject, "destroy_quietly", lambda *_a: None)
    monkeypatch.setattr(_copy_mutability, "read_attributes", read_attributes)


def _test(name: str) -> tuple[Any, Any]:
    return getattr(subject.TestAttributeEscalation(), name), SimpleNamespace(raw=object(), sh=1)


@pytest.mark.parametrize(("name", "attribute", "forbidden"), _CASES)
def test_refused_change_passes_without_a_read(
    name: str, attribute: int, forbidden: bool, monkeypatch: pytest.MonkeyPatch
) -> None:
    _prepare(monkeypatch, None, int(CKR_ATTRIBUTE_READ_ONLY))
    assert_runs(*_test(name))


@pytest.mark.parametrize(("name", "attribute", "forbidden"), _CASES)
def test_changed_attribute_fails(
    name: str, attribute: int, forbidden: bool, monkeypatch: pytest.MonkeyPatch
) -> None:
    _prepare(monkeypatch, {attribute: forbidden})
    with pytest.raises(pytest.fail.Exception, match="SECURITY"):
        assert_runs(*_test(name))
    (record,) = classification.get_records()
    assert (record.reason, record.kind) == ("self_contradiction", "policy")


@pytest.mark.parametrize(("name", "attribute", "forbidden"), _CASES)
def test_ignored_change_is_an_expected_failure(
    name: str, attribute: int, forbidden: bool, monkeypatch: pytest.MonkeyPatch
) -> None:
    _prepare(monkeypatch, {attribute: not forbidden})
    text = str(assert_xfails(*_test(name), match="did not change"))
    assert "SECURITY" not in text
    (record,) = classification.get_records()
    assert (record.reason, record.kind) == ("honest_deviation", "policy")


@pytest.mark.parametrize(
    "read", [{}, "malformed", CkrAssertionError("no", int(CKR_FUNCTION_FAILED))]
)
@pytest.mark.parametrize(("name", "attribute", "forbidden"), _CASES)
def test_unreadable_attribute_says_that_nothing_was_checked(
    name: str, attribute: int, forbidden: bool, read: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    _prepare(monkeypatch, {attribute: b"\x02\x02"} if read == "malformed" else read)
    text = str(assert_xfails(*_test(name), match="could not be checked|effect unproved"))
    assert "SECURITY" not in text


def test_undefined_code_of_the_read_fails(monkeypatch: pytest.MonkeyPatch) -> None:
    _prepare(monkeypatch, CkrAssertionError("no", 0x1234))
    with pytest.raises(pytest.fail.Exception, match="undefined"):
        assert_runs(*_test("test_sensitive_cannot_be_set_false"))
