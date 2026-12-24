"""The object for the empty attribute request comes from a search whose code is judged."""

# ruff: noqa: N802 -- the names are those of the PKCS#11 functions

from __future__ import annotations

from types import SimpleNamespace
from typing import Any

import pytest

from pkcs11_check import classification
from pkcs11_check.raw import types_std as t
from pkcs11_check.testcases.security import test_template_count_edges as edges
from tests._skip_assert import assert_runs, assert_skips, assert_xfails

NO_SKIP_OR_XFAIL = True


class _Module:
    def __init__(self, find: int = 0, objects: int = 1, final: int = 0) -> None:
        self.find, self.objects, self.final = find, objects, final
        self.closed = 0

    def C_FindObjectsInit(self, *_args: Any) -> int:
        return 0

    def C_FindObjects(self, _sh: int, found: Any, _size: int, count: Any) -> int:
        if self.find == 0:
            found[0] = 7
            count._obj.value = self.objects
        return self.find

    def C_FindObjectsFinal(self, _sh: int) -> int:
        self.closed += 1
        return self.final

    def C_GetAttributeValue(self, _sh: int, handle: int, _template: Any, _count: int) -> int:
        assert handle == 7
        return 0


def _session(**kwargs: int) -> SimpleNamespace:
    classification.clear()
    return SimpleNamespace(raw=_Module(**kwargs), sh=1)


_TEST = edges.test_get_attribute_value_zero_count_no_crash


def test_working_search() -> None:
    rs = _session()
    assert_runs(_TEST, rs)
    assert rs.raw.closed == 1


def test_token_without_objects_is_skipped() -> None:
    assert_skips(_TEST, _session(objects=0))


@pytest.mark.parametrize("step", ["find", "final"])
def test_refused_search_is_no_skip(step: str) -> None:
    rs = _session(**{step: int(t.CKR_DEVICE_ERROR)})
    assert_xfails(_TEST, rs)
    assert rs.raw.closed == 1
    rs = _session(**{step: 0x1234})
    with pytest.raises(pytest.fail.Exception):
        assert_runs(_TEST, rs)
    assert classification.get_records()[-1].reason == "self_contradiction"
