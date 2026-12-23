"""Meta-tests for reading a search page by page (``testcases/_find_pages.py``)."""

from __future__ import annotations

from types import SimpleNamespace
from typing import Any

import pytest

from pkcs11_check.raw.types_std import CKR_DEVICE_ERROR, CKR_OK
from pkcs11_check.testcases._find_pages import read_find_pages
from pkcs11_check.testcases._probes import token_admin
from pkcs11_check.testcases.ckr import test_ckr_object as tco


class _Search:
    """A search that hands out ``pages`` in turn, then repeats ``after`` for ever."""

    def __init__(self, *pages: list[int], after: list[int] | None = None, rv: int = 0) -> None:
        self.pages = list(pages)
        self.after = after or []
        self.rv = rv
        self.calls = 0

    def C_FindObjectsInit(self, *_args: Any) -> int:  # noqa: N802
        return int(CKR_OK)

    def C_FindObjects(self, _sh: int, buf: Any, max_count: int, found: Any) -> int:  # noqa: N802
        self.calls += 1
        if not self.pages and self.rv:
            return self.rv
        page = self.pages.pop(0) if self.pages else self.after
        for index, handle in enumerate(page[:max_count]):
            buf[index] = handle
        found._obj.value = len(page)
        return int(CKR_OK)

    def C_FindObjectsFinal(self, _sh: int) -> int:  # noqa: N802
        return int(CKR_OK)


def test_short_pages_are_read_until_the_empty_one() -> None:
    raw = _Search([1], [2], [3])

    pages = read_find_pages(raw, 1)

    assert (pages.end, pages.handles, pages.excess) == ("empty", [1, 2, 3], 0)
    assert raw.calls == 4


def test_an_empty_search_costs_one_call() -> None:
    raw = _Search()

    assert read_find_pages(raw, 1).end == "empty"
    assert raw.calls == 1


def test_the_same_handles_for_ever_end_the_loop() -> None:
    raw = _Search([1], after=[1])

    pages = read_find_pages(raw, 1)

    assert (pages.end, pages.handles) == ("repeated", [1])
    assert raw.calls == 2


def test_new_handles_for_ever_end_at_the_limit() -> None:
    class _Endless(_Search):
        def C_FindObjects(self, sh: int, buf: Any, max_count: int, found: Any) -> int:  # noqa: N802
            self.pages = [[self.calls + 1]]
            return super().C_FindObjects(sh, buf, max_count, found)

    raw = _Endless()

    pages = read_find_pages(raw, 1, max_handles=8)

    assert pages.end == "limit"
    assert raw.calls == 9


def test_a_later_refusal_keeps_its_return_value() -> None:
    pages = read_find_pages(_Search([1], rv=int(CKR_DEVICE_ERROR)), 1)

    assert (pages.end, pages.rv, pages.handles) == ("refused", int(CKR_DEVICE_ERROR), [1])


def test_a_count_above_the_buffer_is_reported_not_indexed() -> None:
    class _Overstating(_Search):
        def C_FindObjects(self, sh: int, buf: Any, max_count: int, found: Any) -> int:  # noqa: N802
            rv = super().C_FindObjects(sh, buf, max_count, found)
            if found._obj.value:
                found._obj.value = max_count + 3
            return rv

    pages = read_find_pages(_Overstating([1, 2]), 1, page_size=2)

    assert (pages.handles, pages.excess, pages.largest) == ([1, 2], 3, 5)


def _ctx(raw: Any) -> Any:
    return SimpleNamespace(raw=raw)


def test_labelled_search_of_the_token_probe_reads_every_page() -> None:
    assert token_admin._find_labeled(_ctx(_Search([1], [2])), 1, b"x") == (0, [1, 2], 0)


@pytest.mark.timeout(20)
def test_labelled_search_that_never_ends_is_not_counted() -> None:
    with pytest.raises(AssertionError, match="never ended"):
        token_admin._find_labeled(_ctx(_Search([1], after=[1])), 1, b"x")


def _null_template_match_all(monkeypatch: pytest.MonkeyPatch, raw: _Search) -> None:
    monkeypatch.setattr(tco, "skip_unless_create_object_supported", lambda *_a: None)
    monkeypatch.setattr(tco, "create_object", lambda *_a, **_k: 7)
    monkeypatch.setattr(tco, "destroy_quietly", lambda *_a: None)
    monkeypatch.setattr(tco, "with_known_handles", lambda _r, _s, found, _k: found)
    rs = SimpleNamespace(raw=raw, sh=1)
    tco.TestFindObjectsErrors().test_find_objects_null_template_zero_count_matches_all(rs)


def test_match_all_accepts_one_object_per_call_on_a_full_token(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _null_template_match_all(monkeypatch, _Search(*([handle] for handle in range(1, 301))))


def test_match_all_that_never_ends_still_fails(monkeypatch: pytest.MonkeyPatch) -> None:
    with pytest.raises(pytest.fail.Exception, match="did not end"):
        _null_template_match_all(monkeypatch, _Search(after=[7]))
