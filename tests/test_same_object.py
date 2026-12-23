"""A module may return a known object under a new handle (PKCS#11 v3.2 section 3.4)."""

from __future__ import annotations

import ast
import ctypes
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

import pkcs11_check.testcases
from pkcs11_check.raw import recipes
from pkcs11_check.raw.same_object import returned, with_known_handles
from pkcs11_check.raw.types_std import (
    CKA_CLASS,
    CKA_ID,
    CKA_LABEL,
    CKA_TOKEN,
    CKA_VALUE,
    CKO_DATA,
    CKO_SECRET_KEY,
    CKR_ATTRIBUTE_SENSITIVE,
    CKR_GENERAL_ERROR,
    CKR_OBJECT_HANDLE_INVALID,
    CKR_OK,
)
from pkcs11_check.testcases._exact_search import check_exact_and_changed_search
from pkcs11_check.testcases.test_session_edge_cases import _staged_among


def _number(value: int) -> bytes:
    return int(value).to_bytes(ctypes.sizeof(ctypes.c_ulong), "little")


def _key(label: bytes = b"", **more: bytes) -> dict[int, bytes]:
    return {CKA_CLASS: _number(CKO_SECRET_KEY), CKA_LABEL: label, CKA_ID: more.get("id", b"")}


class _Module:
    """``names`` maps every valid handle to an object; ``hits`` is what a search returns."""

    def __init__(self, names: dict[int, dict[int, bytes]], hits: list[list[int]] | None = None):
        self.names, self.hits = names, list(hits or [])
        self.reads: list[tuple[int, int]] = []
        self.page: list[int] = []

    def C_GetAttributeValue(self, _sh: int, handle: int, attr: Any, _count: int) -> int:  # noqa: N802
        entry = attr._obj if hasattr(attr, "_obj") else attr[0]
        self.reads.append((int(handle), int(entry.type)))
        if handle not in self.names:
            return int(CKR_OBJECT_HANDLE_INVALID)
        value = self.names[handle].get(int(entry.type))
        if value is None:
            return int(CKR_ATTRIBUTE_SENSITIVE)
        if entry.pValue:
            ctypes.memmove(entry.pValue, value, len(value))
        entry.ulValueLen = len(value)
        return int(CKR_OK)

    def C_FindObjectsInit(self, *_args: Any) -> int:  # noqa: N802
        self.page = self.hits.pop(0)
        return int(CKR_OK)

    def C_FindObjects(self, _sh: int, out: Any, _size: int, count: Any) -> int:  # noqa: N802
        for index, handle in enumerate(self.page):
            out[index] = handle
        count._obj.value, self.page = len(self.page), []
        return int(CKR_OK)

    def C_FindObjectsFinal(self, _sh: int) -> int:  # noqa: N802
        return int(CKR_OK)


def test_a_module_with_fixed_handles_is_asked_for_nothing() -> None:
    module = _Module({1: _key(b"a"), 2: _key(b"b"), 3: _key(b"c")})
    assert with_known_handles(module, 7, [1, 2, 3], [1, 2]) == [1, 2, 3]
    assert with_known_handles(module, 7, [1], [1, 2]) == [1]
    assert module.reads == []


def test_a_known_object_keeps_its_handle() -> None:
    mine = _key(b"mine")
    module = _Module({5: mine, 105: mine, 9: _key(b"other")})
    assert with_known_handles(module, 7, [9, 105], [5]) == [9, 5]


@pytest.mark.parametrize("other", [_key(b"other"), _key(b"mine", id=b"2"), {}])
def test_another_object_keeps_its_own(other: dict[int, bytes]) -> None:
    module = _Module({5: _key(b"mine", id=b"1"), 9: other})
    assert with_known_handles(module, 7, [9], [5]) == [9]


def test_two_equal_objects_stay_two() -> None:
    twin = _key(b"twin")
    module = _Module(dict.fromkeys((5, 6, 105, 106), twin))
    assert sorted(with_known_handles(module, 7, [105, 106], [5, 6])) == [5, 6]
    assert with_known_handles(module, 7, [105], [5, 6]) == [5]


def test_an_object_left_behind_is_not_taken_for_a_destroyed_one() -> None:
    module = _Module({105: _key(b"same")})  # 5 had the same label and is gone
    assert with_known_handles(module, 7, [105], [5]) == [105]


def test_one_new_object_among_renumbered_ones_stays_new() -> None:
    same = _key(b"")
    module = _Module(dict.fromkeys((5, 105, 106), same))
    after = with_known_handles(module, 7, [105, 106], [5])
    assert len(set(after) - {5}) == 1


def test_no_key_value_is_read() -> None:
    secret = {**_key(b"k"), CKA_VALUE: b"secret"}
    data = {CKA_CLASS: _number(CKO_DATA), CKA_VALUE: b"public"}
    module = _Module({5: secret, 105: secret, 6: data, 106: data})
    assert with_known_handles(module, 7, [105, 106], [5, 6]) == [5, 6]
    assert {handle for handle, attribute in module.reads if attribute == CKA_VALUE} == {6, 106}


@pytest.mark.parametrize("search", ["find_objects", "find_objects_exhaustive"])
def test_searches_return_the_known_handle(search: str) -> None:
    module: Any = _Module({5: _key(b"x"), 105: _key(b"x")}, hits=[[105], [105]])
    assert getattr(recipes, search)(module, 7) == [105]
    assert getattr(recipes, search)(module, 7, known=(5,)) == [5]


def test_a_witness_search_returns_its_targets() -> None:
    module: Any = _Module({5: _key(b"x"), 105: _key(b"x")}, hits=[[105]])
    assert recipes.find_object_witnesses(module, 7, None, target_handles=(5,)) == [5]


def _exact_search(exact: list[int], changed: list[int]) -> None:
    module = _Module({5: _key(b"x"), 105: _key(b"x"), 9: _key(b"y")}, hits=[exact, changed])
    check_exact_and_changed_search(
        SimpleNamespace(raw=module, sh=7),
        exact_template={CKA_LABEL: b"x"},
        changed_template={CKA_LABEL: b"z"},
        expected_handle=5,
        label="search",
    )


def test_exact_search_accepts_a_new_handle() -> None:
    _exact_search([105], [])


@pytest.mark.parametrize(("exact", "changed"), [([9], []), ([], []), ([105], [105]), ([5], [105])])
def test_exact_search_still_finds_faults(exact: list[int], changed: list[int]) -> None:
    """The last two return the object for a wrong value, under a handle not seen before."""
    with pytest.raises(pytest.fail.Exception):
        _exact_search(exact, changed)


def test_a_foreign_object_is_never_taken_for_the_staged_one() -> None:
    """A search that ignores the label returns objects of the user; they must not be destroyed."""
    session = {CKA_TOKEN: b"\x00"}
    ours, user = {**_key(b"unique"), **session}, {**_key(b"payroll"), **session}
    kept = {**_key(b"unique"), CKA_TOKEN: b"\x01"}
    module = _Module({5: user, 6: kept, 7: ours})
    assert _staged_among(module, 1, [5, 6], "unique") is None
    assert _staged_among(module, 1, [5, 6, 7], "unique") == (7, "ours")
    assert _staged_among(module, 1, [5, 99], "unique") == (99, "gone")
    del user[CKA_LABEL]
    assert _staged_among(module, 1, [5, 6], "unique") == (5, "unknown")
    assert _staged_among(module, 1, [5, 7], "unique") == (7, "ours")


def test_only_a_successful_call_returns_a_handle() -> None:
    assert returned(CKR_OK, 5, 0, 0x51515151, 6) == (5, 6)
    assert returned(CKR_GENERAL_ERROR, 5) == ()


def test_an_object_that_hides_an_attribute_is_another_object() -> None:
    hidden = _key()
    del hidden[CKA_LABEL]
    module = _Module({5: _key(b"ours"), 9: hidden}, [])
    assert with_known_handles(module, 1, [9], [5]) == [9]


def test_a_known_handle_given_twice_counts_once() -> None:
    module = _Module({5: _key(b"twin"), 8: _key(b"twin"), 9: _key(b"twin")}, [])
    assert with_known_handles(module, 1, [8, 9], iter([5, 5])) == [5, 9]


def test_only_objects_with_our_label_are_destroyed(monkeypatch: pytest.MonkeyPatch) -> None:
    hidden = _key()
    del hidden[CKA_LABEL]
    module = _Module({5: _key(b"payroll"), 6: _key(b"ours"), 7: hidden}, [])
    destroyed: list[int] = []
    monkeypatch.setattr(recipes, "destroy_quietly", lambda _raw, _sh, h: destroyed.append(h))
    assert recipes.destroy_labeled(module, 1, [5, 6, 7, 6, 8], "ours") == [6]
    assert destroyed == [6]


def test_no_test_destroys_search_results_unseen() -> None:
    """A search that ignores its template returns the objects of the user."""
    bad = []
    for path in Path(pkcs11_check.testcases.__path__[0]).rglob("*.py"):
        for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
            if not isinstance(node, ast.For) or not isinstance(node.target, ast.Name):
                continue
            source = ast.unparse(node.iter)
            if "find" not in source and "found" not in source and "_search" not in source:
                continue
            for call in ast.walk(node):
                if isinstance(call, ast.Call) and call.args:
                    name = ast.unparse(call.func).rsplit(".", 1)[-1]
                    if name in ("destroy_quietly", "C_DestroyObject"):
                        if ast.unparse(call.args[-1]) == node.target.id:
                            bad.append(f"{path.name}:{node.lineno}")
    assert bad == []
