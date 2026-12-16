"""Avoid per-file rescans and repeated parsing without skipping transport reads."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

import pytest

from pkcs11_check.core import shard_plan as sp
from tests.test_shard_plan import _build


def _equal(path: Path, shards: int = 2):
    files = [f"pkg/test_{n:02}.py" for n in range(13)]
    groups = tuple((f, (f"{f}::test_item[0]", f"{f}::test_item[1]")) for f in files)
    ids = tuple(n for _, members in groups for n in members)
    return _build(
        path,
        eligible=ids,
        selected=reversed(ids),
        admitted=list(ids),
        exclusions={},
        affinity_groups=groups,
        num_shards=shards,
    )


def test_build_serializes_equal_complete_rosters_once(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    seen = []
    encode = sp._roster_jsonl_bytes

    def counted(ids):
        seen.append(len(ids))
        return encode(ids)

    monkeypatch.setattr(sp, "_roster_jsonl_bytes", counted)
    made = _equal(tmp_path / "bundle")
    assert seen.count(len(made.admitted)) == 1
    assert made == sp.load_shard_plan(tmp_path / "bundle")


def test_read_authenticates_all_three_equal_sidecars_and_parses_once(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    path = tmp_path / "bundle"
    made = _equal(path)
    reads = []
    parses = []
    read = sp._read_bundle_file
    parse = sp._parse_roster_jsonl

    def counted_read(root, rel, *args, **kwargs):
        reads.append(rel)
        return read(root, rel, *args, **kwargs)

    def counted_parse(raw, label):
        parses.append(label)
        return parse(raw, label)

    monkeypatch.setattr(sp, "_read_bundle_file", counted_read)
    monkeypatch.setattr(sp, "_parse_roster_jsonl", counted_parse)
    assert made == sp.load_shard_plan(path)
    assert {sp.ELIGIBLE_FILE, sp.SELECTED_FILE, sp.ADMITTED_FILE} <= set(reads)
    assert len(parses) == 1


def test_read_file_grouping_does_not_partition_every_id_per_file(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    path = tmp_path / "bundle"
    made = _equal(path, shards=1)
    count = 0
    original = sp._sorted_unique

    class Counted(str):
        def partition(self, sep: str):
            nonlocal count
            count += 1
            return super().partition(sep)

    def wrap(ids, label):
        validated = original(ids, label)
        if label.startswith("shards/"):
            return tuple(map(Counted, validated))
        return validated

    monkeypatch.setattr(sp, "_sorted_unique", wrap)
    assert made == sp.load_shard_plan(path)
    assert count <= 4 * len(made.admitted)


def test_roster_handles_exact_control_and_parameter_bytes(tmp_path: Path) -> None:
    file = "pkg/test_a.py"
    ids = tuple(
        sorted(
            f"{file}::test_a[{e}]"
            for e in (
                "a::b",
                "c/d",
                "a\\b",
                "x\ny",
                "α",
                "🧪",
                "x\u2028y",
                'a"b',
                "\0",
                "\t",
                "[0]",
            )
        )
    )
    canonical = b"".join(
        (
            json.dumps({"nodeid": n}, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
            + "\n"
        ).encode()
        for n in ids
    )
    path = tmp_path / "bundle"
    plan = _build(
        path,
        eligible=ids,
        selected=ids,
        admitted=ids,
        exclusions={},
        affinity_groups=((file, ids),),
        num_shards=1,
    )
    for rel in (sp.ELIGIBLE_FILE, sp.SELECTED_FILE, sp.ADMITTED_FILE):
        assert (path / rel).read_bytes() == canonical
    assert plan.shards[0].node_digest == hashlib.sha256(canonical).hexdigest()
    assert plan == sp.load_shard_plan(path)


def test_three_different_rosters_roundtrip(tmp_path: Path) -> None:
    ids = tuple(f"test_a.py::test_pair[{i}]" for i in range(3))
    path = tmp_path / "bundle"
    made = _build(
        path,
        eligible=ids,
        selected=ids[1:],
        admitted=ids[2:],
        exclusions={ids[1]: "disabled baseline"},
        affinity_groups=(("test_a.py", ids[2:]),),
        num_shards=1,
    )
    assert made == sp.load_shard_plan(path)
