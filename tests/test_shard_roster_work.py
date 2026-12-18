"""Avoid per-file rescans and repeated parsing without skipping transport reads."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

import pytest

from pkcs11_check.core import shard_plan as sp
from tests.test_shard_plan import _build, _reseal_plan_and_transport, _reseal_transport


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


def _assert_shared_ids(plan: sp.ShardPlan) -> None:
    # Each value is independently verified. An admitted ID need not
    # occupy a second string after its shard document has been read.
    owners = {node: node for node in plan.eligible}
    assert all(owners[n] is n for n in plan.selected)
    assert all(owners[n] is n for n in plan.admitted)
    assert all(owners[n] is n for n, _ in plan.exclusions)
    assert all(owners[n] is n for shard in plan.shards for n in shard.nodeids)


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
    loaded = sp.load_shard_plan(path)
    assert made == loaded
    assert {sp.ELIGIBLE_FILE, sp.SELECTED_FILE, sp.ADMITTED_FILE} <= set(reads)
    assert len(parses) == 1
    _assert_shared_ids(loaded)


def test_load_reuses_verified_transport_and_shard_digests(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    path = tmp_path / "bundle"
    made = _equal(path, shards=4)
    seen = []
    hashes = []
    shards = [(path / sp.SHARD_DIR / f"{i:04d}.json").read_bytes() for i in range(4)]
    parse, sha = sp._strict_parse_json, sp._sha256_hex

    def counted(raw, label):
        seen.append(label)
        return parse(raw, label)

    def counted_sha(raw):
        if raw in shards:
            hashes.append(raw)
        return sha(raw)

    monkeypatch.setattr(sp, "_strict_parse_json", counted)
    monkeypatch.setattr(sp, "_sha256_hex", counted_sha)
    assert made == sp.load_shard_plan(path)
    assert (seen.count(sp.TRANSPORT_FILE), len(hashes)) == (1, 4)
    assert hashes == shards


def test_shard_ref_must_agree_with_verified_bytes(tmp_path: Path) -> None:
    path = tmp_path / "bundle"
    _equal(path)

    def wrong_digest(plan):
        refs = plan["assignment"]["shards"]
        assert refs[0]["sha256"] != refs[1]["sha256"]
        refs[0]["sha256"] = refs[1]["sha256"]

    _reseal_plan_and_transport(path, wrong_digest)
    with pytest.raises(sp.ShardPlanError, match="assignment sha256 mismatch"):
        sp.load_shard_plan(path)


def test_unhashable_shard_id_reaches_portable_id_validation(tmp_path: Path) -> None:
    path = tmp_path / "bundle"
    _equal(path)
    name = "shards/0000.json"
    file = path / name
    data = json.loads(file.read_bytes())
    data["nodeids"][0] = ["not a string"]
    file.write_bytes(json.dumps(data, sort_keys=True, separators=(",", ":")).encode())

    def update_ref(plan):
        plan["assignment"]["shards"][0]["sha256"] = hashlib.sha256(file.read_bytes()).hexdigest()

    _reseal_plan_and_transport(path, update_ref)
    _reseal_transport(path, name)
    with pytest.raises(sp.ShardPlanError, match="portable node-id must be a non-empty string"):
        sp.load_shard_plan(path)


def test_roster_error_priority_and_utf8_byte_limits(monkeypatch: pytest.MonkeyPatch) -> None:
    a = b'{"nodeid":"a.py::a"}\n'
    b = b'{"nodeid":"b.py::b"}\n'
    # A bad later row takes precedence over an earlier duplicate or inversion.
    failures = (
        (a + a, "duplicate node-id"),
        (b + b + a, "deterministic sorted order"),
        (b + b + a + b'{"nodeid": "z.py::z"}\n', "non-canonical"),
        (a + b"\xf0\x9f", "not valid UTF-8"),
        (b"[]", "final LF"),
    )
    for data, reason in failures:
        with pytest.raises(sp.ShardPlanError, match=reason):
            sp._parse_roster_jsonl(data, "roster")
    monkeypatch.setattr(sp, "MAX_ROSTER_LINES", 1)
    with pytest.raises(sp.ShardPlanError, match="line count"):
        sp._parse_roster_jsonl(b"invalid\n" + a, "roster")
    with pytest.raises(sp.ShardPlanError, match="not valid UTF-8"):
        sp._parse_roster_jsonl(b"invalid\n" + a + b"\xff\n", "roster")

    # Put a four-byte character across a 64 KiB validation cut.
    prefix = b'{"nodeid":"a.py::test['
    length = (1 << 16) - len(prefix) - 1
    raw = prefix + b"x" * length + "\U0001f9ea".encode() + b']"}\n'
    monkeypatch.setattr(sp, "MAX_ROSTER_LINE_BYTES", len(raw) - 1)
    assert sp._parse_roster_jsonl(raw, "roster") == ("a.py::test[" + "x" * length + "\U0001f9ea]",)
    monkeypatch.setattr(sp, "MAX_ROSTER_LINE_BYTES", len(raw) - 2)
    with pytest.raises(sp.ShardPlanError, match="line exceeds bound"):
        sp._parse_roster_jsonl(raw, "roster")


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


def test_equal_filtered_sidecars_still_share_a_tuple(tmp_path: Path) -> None:
    ids = tuple(f"test_add.py::test_case[{i}]" for i in range(10))
    path = tmp_path / "bundle"
    made = _build(
        path,
        eligible=ids,
        selected=ids[8:],
        admitted=ids[8:],
        exclusions={},
        affinity_groups=(("test_add.py", ids[8:]),),
        num_shards=1,
    )
    loaded = sp.load_shard_plan(path)
    assert loaded == made
    assert loaded.admitted is loaded.selected
    _assert_shared_ids(loaded)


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
    loaded = sp.load_shard_plan(path)
    assert made == loaded
    _assert_shared_ids(loaded)


def test_node_digest_does_not_materialize_the_roster(monkeypatch: pytest.MonkeyPatch) -> None:
    nodes = ("test_β.py::test_item[a\n\u2028|🐱]", 'test_a.py::test_item[quote"\0\t]')
    canonical = b"".join(
        (
            json.dumps({"nodeid": n}, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
            + "\n"
        ).encode()
        for n in sorted(nodes)
    )
    # The file writer and the digest still agree, but a hash-only caller
    # should not allocate a complete roster byte string.
    assert sp._roster_jsonl_bytes(sorted(nodes)) == canonical

    def reject(_nodes: object) -> bytes:
        pytest.fail("a digest-only caller materialized its whole roster")

    monkeypatch.setattr(sp, "_roster_jsonl_bytes", reject)
    assert sp._node_digest(nodes) == hashlib.sha256(canonical).hexdigest()
    assert sp._node_digest(()) == hashlib.sha256(b"").hexdigest()
