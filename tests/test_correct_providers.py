"""Behaviour the standard allows must not count against a module."""

from __future__ import annotations

from collections.abc import Callable, Sequence
from types import SimpleNamespace
from typing import Any

import pytest

from pkcs11_check import classification as C  # noqa: N812 - existing classification convention
from pkcs11_check.raw.recipes import find_objects
from pkcs11_check.raw.rv import CkrAssertionError
from pkcs11_check.raw.types_std import (
    CKR_DEVICE_ERROR,
    CKR_KEY_FUNCTION_NOT_PERMITTED,
    CKR_KEY_HANDLE_INVALID,
    CKR_OK,
    CKR_SIGNATURE_INVALID,
)
from pkcs11_check.testcases import test_access
from pkcs11_check.testcases.wycheproof import test_wycheproof_rsa_pss as pss


class _Search:
    """C_FindObjects that answers with the given pages, then with ``rest`` for ever."""

    def __init__(self, pages: Sequence[Sequence[int]], rest: Sequence[int] = ()) -> None:
        self.pages, self.rest = [list(page) for page in pages], list(rest)
        self.asked: list[int] = []
        self.final = 0
        self.fail_at: int | None = None

    def C_FindObjectsInit(self, *_args: Any) -> int:  # noqa: N802
        return int(CKR_OK)

    def C_FindObjects(self, _sh: int, out: Any, room: int, count: Any) -> int:  # noqa: N802
        if self.fail_at == len(self.asked):
            return int(CKR_DEVICE_ERROR)
        self.asked.append(room)
        page = (self.pages.pop(0) if self.pages else self.rest)[:room]
        for i, handle in enumerate(page):
            out[i] = handle
        count._obj.value = len(page)
        return int(CKR_OK)

    def C_FindObjectsFinal(self, _sh: int) -> int:  # noqa: N802
        self.final += 1
        return int(CKR_OK)


def _find(raw: _Search, **more: Any) -> list[int]:
    return find_objects(raw, 1, **more)  # type: ignore[arg-type]


@pytest.mark.parametrize("pages", [[[1, 2, 3]], [[1], [2], [3]], [[1, 2], [3]]])
def test_a_search_may_answer_in_any_number_of_pages(pages: list[list[int]]) -> None:
    raw = _Search(pages)
    assert _find(raw) == [1, 2, 3]
    assert raw.final == 1


def test_an_empty_search_costs_one_call() -> None:
    raw = _Search([])
    assert _find(raw) == [] and raw.asked == [256]


def test_a_search_never_takes_more_than_asked() -> None:
    raw = _Search([[1, 2], [3, 4], [5, 6]])
    assert _find(raw, max_count=3) == [1, 2, 3]
    assert raw.asked == [3, 1]


def test_a_module_that_repeats_its_answer_does_not_hang_the_search() -> None:
    raw = _Search([], rest=[7, 8])
    assert _find(raw) == [7, 8] and raw.final == 1


def test_an_error_on_a_later_page_is_reported_and_ends_the_search() -> None:
    raw = _Search([[1], [2]])
    raw.fail_at = 1
    with pytest.raises(CkrAssertionError):
        _find(raw)
    assert raw.final == 1


@pytest.mark.parametrize("code", [CKR_KEY_HANDLE_INVALID, CKR_KEY_FUNCTION_NOT_PERMITTED])
def test_a_public_key_that_cannot_verify_is_an_expected_failure(code: int) -> None:
    C.clear()
    try:
        raise CkrAssertionError("refused", int(code), "C_VerifyInit")
    except CkrAssertionError as exc:
        with pytest.raises(pytest.xfail.Exception):
            pss._xfail_if_rsa_pss_runtime_reject(exc, "RSA-PSS")
    C.clear()


def test_a_valid_signature_called_invalid_still_fails() -> None:
    try:
        raise CkrAssertionError("refused", int(CKR_SIGNATURE_INVALID), "C_Verify")
    except CkrAssertionError as exc:
        with pytest.raises(pytest.fail.Exception, match="called valid data invalid"):
            pss._xfail_if_rsa_pss_runtime_reject(exc, "RSA-PSS")
    C.clear()


@pytest.fixture
def token(monkeypatch: pytest.MonkeyPatch) -> Callable[[bool], list[str]]:
    """Run the public session test on a token with one private object."""

    def run(leaks: bool) -> list[str]:
        calls = ["login"]

        def find(_raw: Any, _sh: int, _tmpl: Any) -> list[int]:
            return [5] if leaks or calls[-1] == "login" else []

        monkeypatch.setattr(test_access, "find_objects", find)
        monkeypatch.setattr(test_access, "logout", lambda *_a: calls.append("logout"))
        monkeypatch.setattr(test_access, "login_user", lambda *_a: calls.append("login"))
        config = SimpleNamespace(pin="1234")
        try:
            test_access.TestLoginStates().test_public_session_no_private_keys(
                SimpleNamespace(raw=object(), sh=1), config
            )
        except AssertionError:
            calls.append("failed")
        return calls

    return run


def test_private_objects_are_searched_after_the_logout(token: Any) -> None:
    assert token(False) == ["login", "logout", "login"]


def test_a_private_object_visible_without_login_fails(token: Any) -> None:
    assert token(True) == ["login", "logout", "login", "failed"]


def test_a_search_that_repeats_itself_is_stopped_and_reported() -> None:
    from pkcs11_check import compliance

    class Raw:
        def C_FindObjectsInit(self, *_args: Any) -> int:  # noqa: N802
            return int(CKR_OK)

        C_FindObjectsFinal = C_FindObjectsInit

        def C_FindObjects(self, _sh: int, out: Any, _n: int, found: Any) -> int:  # noqa: N802
            out[0], found._obj.value = 7, 1
            return int(CKR_OK)

    compliance.clear_notes()
    assert find_objects(Raw(), 1) == [7]  # type: ignore[arg-type]
    (note,) = compliance.get_notes()
    compliance.clear_notes()
    assert "same handles again" in note.description
