"""Physical aliases are looked up only after exact and layout matches."""

from __future__ import annotations

from pathlib import Path

import pytest

from pkcs11_check.core import test_selection as selection


def test_unrelated_disabled_entries_do_not_require_an_item_cross_product(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    root = tmp_path / "arithmetic"
    root.mkdir()
    (root / "sub").mkdir()
    file = root / "test_math.py"
    file.touch()
    monkeypatch.setattr(selection, "get_testcases_root", lambda: root)
    calls: list[tuple[str, str]] = []
    real = selection._disabled_entry_matches_file

    def counted(entry: str, key: str, tail: str) -> bool:
        calls.append((entry, tail))
        return real(entry, key, tail)

    monkeypatch.setattr(selection, "_disabled_entry_matches_file", counted)
    tails = [rf"test_sum[x::{i}\v]" for i in range(64)]
    disabled = {f"unused.py::test_other[{i}]" for i in range(256)}
    disabled.add(r"sub\..\test_math.py::" + tails[1])
    disabled.add("test_math.py::" + tails[2])
    forms = [(f"{file.name}::{tail}", f"{file.as_posix()}::{tail}") for tail in tails]
    matcher = selection.prepare_selection_matcher(disabled, forms)
    hits = [
        i
        for i, pair in enumerate(forms)
        if matcher.matches(pair, file_key=str(file), tail=tails[i])
    ]
    assert hits == [1, 2]
    assert len(calls) <= 1
    assert all(tail == tails[1] for _, tail in calls)


def test_same_tail_must_still_resolve_its_file(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(selection, "get_testcases_root", lambda: tmp_path)
    for folder in ("a", "b"):
        (tmp_path / folder).mkdir()
        (tmp_path / folder / "test_math.py").touch()
    tail = r"test_product[x::1\v]"
    entries = {"a/../a/test_math.py::" + tail, "missing.py::" + tail}
    forms = [
        (f"{p}/test_math.py::{tail}", f"{tmp_path.as_posix()}/{p}/test_math.py::{tail}")
        for p in ("a", "b")
    ]
    matcher = selection.prepare_selection_matcher(entries, forms)
    verdicts = [
        matcher.matches(pair, file_key=pair[1].partition("::")[0], tail=tail) for pair in forms
    ]
    assert verdicts == [True, False]
