"""Collection writers keep every byte of evidence across failures.

The pretty helper manifest and the compact items-only cache round-trip
through the same readers; the cache alone carries no skips and no completion
signal. A failed encode or replace keeps the previous file intact and leaves
no temp files behind. The batched cache encoding is byte-identical to the
whole-payload form, and non-flat inputs still take the legacy path.
"""

from __future__ import annotations

import os
from pathlib import Path
from typing import cast
from unittest.mock import patch

import pytest

from pkcs11_check.core import collection as col


def _rows(n: int) -> list[col.CollectedPytestItem]:
    return [
        col.CollectedPytestItem(
            f"test_\u03bc.py::test_case[\u03b1-{i:04d}::one\\\\two]",
            "collection/\u03bc/test_\u03bc.py",
            ["xfail" if i % 2 else "skip", "subprocess_per_test", "profile_\u03b2"],
        )
        for i in range(n)
    ]


@pytest.mark.parametrize("n", [0, 1, 511, 512, 513, 1025])
def test_writers_round_trip_without_moving_evidence(tmp_path: Path, n: int) -> None:
    rows = _rows(n)
    skips = [col.CollectedSkip("optional_\u03b2.py", "unavailable input\nretry separately")]
    completed = col.CollectionCompletion(True, n, 0 if n else 5, n + 1, n + 1, n, 1, False)
    manifest, cache = tmp_path / "fresh.json", tmp_path / "cache.json"
    col.save_collection_manifest(manifest, rows, skips, completion=completed)
    col._write_collection_cache(cache, rows)
    assert col.load_collection_manifest_with_skips(manifest) == (rows, skips)
    assert col.load_collection_completed(manifest) == completed
    assert col.load_collection_manifest_with_skips(cache) == (rows, [])
    assert col.load_collection_completed(cache) is None
    if os.name == "posix":
        assert cache.stat().st_mode & 0o077 == 0


def test_failed_replace_keeps_previous_cache(tmp_path: Path) -> None:
    cache = tmp_path / "prior.json"
    col._write_collection_cache(cache, _rows(1))
    original = cache.read_bytes()
    with patch.object(os, "replace", side_effect=OSError("synthetic replacement failure")):
        col._write_collection_cache(cache, _rows(513))
    assert cache.read_bytes() == original
    assert col._read_collection_cache(cache) == _rows(1)
    assert set(tmp_path.iterdir()) == {cache}


@pytest.mark.parametrize("writer", ["helper", "cache"])
def test_failed_encode_keeps_previous_bytes(tmp_path: Path, writer: str) -> None:
    path = tmp_path / "prior.json"
    write = col.save_collection_manifest if writer == "helper" else col._write_collection_cache
    write(path, _rows(1))
    original = path.read_bytes()
    invalid = _rows(513)
    invalid.append(col.CollectedPytestItem("case", "demo.py", cast("list[str]", [object()])))
    with pytest.raises(TypeError):
        write(path, invalid)
    assert path.read_bytes() == original
    assert col.load_collection_manifest(path) == _rows(1)
    assert set(tmp_path.iterdir()) == {path}


@pytest.mark.parametrize("n", [0, 1, 511, 512, 513, 1025])
def test_batched_cache_matches_whole_payload_bytes(tmp_path: Path, n: int) -> None:
    rows = _rows(n)
    batched, whole = tmp_path / "batched.json", tmp_path / "whole.json"
    assert col._cache_items_are_flat(rows)
    col._write_collection_cache_batched(batched, rows)
    col._write_collection_cache_whole(whole, rows)
    assert batched.read_bytes() == whole.read_bytes()
    assert col.load_collection_manifest(batched) == rows


def test_non_flat_input_takes_the_legacy_path(tmp_path: Path) -> None:
    class _Subclassed(col.CollectedPytestItem):
        pass

    rows = [_Subclassed("case", "demo.py", ["skip"])]
    assert not col._cache_items_are_flat(rows)
    assert not col._cache_items_are_flat(cast("list[col.CollectedPytestItem]", tuple(_rows(1))))
    cache = tmp_path / "cache.json"
    col._write_collection_cache(cache, rows)
    assert col.load_collection_manifest(cache) == [
        col.CollectedPytestItem("case", "demo.py", ["skip"])
    ]
