"""Bounded cache-sidecar read: JSON remains authoritative."""

from __future__ import annotations

import io
import json
import marshal
import os
from pathlib import Path
from typing import Any, BinaryIO

import pytest

from pkcs11_check.testcases import data


class Meter(io.BufferedReader):
    def __init__(self, path: Path):
        super().__init__(io.FileIO(path, "rb"))
        self.reads: list[int] = []
        self.pieces = 0

    def read(self, size: int | None = -1, /) -> bytes:
        assert size is not None
        self.reads.append(size)
        return super().read(size)

    def readinto(self, buffer: Any, /) -> int:
        self.pieces += 1
        return super().readinto(buffer)


def test_one_bounded_read_for_small_private_sidecar(tmp_path: Path) -> None:
    obj = (([1, 2], "a"), [{"tcId": i, "label": f"case-{i}"} for i in range(3840)])
    path = tmp_path / "sidecar"
    length = path.write_bytes(marshal.dumps(obj))
    with Meter(path) as source:
        assert data._load_vector_sidecar(source) == obj
        assert source.reads == [length] and source.pieces == 0


@pytest.mark.parametrize("size", ["equal", "over"])
def test_stream_oversized_sidecars(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, size: str
) -> None:
    content = (1, ["abc", 1.25, {"a": "b"}])
    path = tmp_path / "sidecar"
    length = path.write_bytes(marshal.dumps(content))
    monkeypatch.setattr(data, "_VECTOR_CACHE_READ_LIMIT", length - int(size == "over"))
    with Meter(path) as source:
        assert data._load_vector_sidecar(source) == content
        if size == "over":
            assert length not in source.reads
        else:
            assert source.reads == [length] and source.pieces == 0


@pytest.mark.parametrize("limit", [0, 2**21])
def test_one_path_equal_size_and_mtime_changed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, limit: int
) -> None:
    path = tmp_path / "case.json"
    sidecar = tmp_path / "cache.marshal"
    monkeypatch.setattr(data, "_vector_cache_path", lambda _: sidecar)
    monkeypatch.setattr(data, "_VECTOR_CACHE_READ_LIMIT", limit)
    calls = 0
    original = data._load_vector_sidecar

    def spy(stream: BinaryIO) -> Any:
        nonlocal calls
        calls += 1
        return original(stream)

    monkeypatch.setattr(data, "_load_vector_sidecar", spy)
    shape = '{"records":[{"tcId":2,"label":"\\u00e9","ok":true,"v":0.5}]}'
    payload = shape.encode()
    path.write_bytes(payload)
    stamp = path.stat().st_mtime_ns
    expected = json.loads(payload)
    assert data.load_json_cached(path) == expected and calls == 0
    with monkeypatch.context() as mp:

        def unexpected(*a: Any, **kw: Any) -> None:
            raise AssertionError("cache hit reparsed JSON")

        mp.setattr(data.json, "loads", unexpected)
        assert data.load_json_cached(path) == expected and calls == 1
    changed = payload.replace(b":2,", b":3,")
    path.write_bytes(changed)
    os.utime(path, ns=(stamp, stamp))
    current = json.loads(changed)
    assert current != expected and data.load_json_cached(path) == current
    raw = sidecar.read_bytes()
    sidecar.write_bytes(raw[:-1])
    assert data.load_json_cached(path) == current and sidecar.read_bytes() == raw
    path.write_bytes(b"{}")
    assert data.load_json_cached(path) == {}
