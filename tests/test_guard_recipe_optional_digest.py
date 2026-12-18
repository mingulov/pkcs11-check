"""The versioned catalog fixture admits both optional digest leaves honestly."""

from __future__ import annotations

import importlib.util
import json
import sys
from pathlib import Path

import pytest

from pkcs11_check.core import nodeids

REPO = Path(__file__).resolve().parents[1]


def test_legacy_catalog_fixture_remains_fileless(tmp_path: Path) -> None:
    nodeids.build_stub_tree(tmp_path, stub_revision=1)
    assert sorted(p.relative_to(tmp_path).as_posix() for p in tmp_path.rglob("*")) == [
        "acvp",
        "acvp/gen-val",
        "acvp/gen-val/json-files",
    ]


def test_current_catalog_fixture_has_only_two_independent_valid_pairs(tmp_path: Path) -> None:
    assert nodeids.STUB_RECIPE_VERSION == 2
    root = nodeids.build_stub_tree(tmp_path)
    acvp = root / "acvp" / "gen-val" / "json-files"
    assert {p.name for p in acvp.iterdir()} == {"SHA2-512-224-1.0", "SHA2-512-256-1.0"}
    answers = {
        224: "6ed0dd02806fa89e25de060c19d3ac86cabb87d6a0ddd05c333b84f4",
        256: "c672b8d1ef56ed28ab87c3622c5114069bdd3ad7b8f9737498d0c01ecef0967a",
    }
    for bits in (224, 256):
        p = acvp / f"SHA2-512-{bits}-1.0"
        assert {f.name for f in p.iterdir()} == {"prompt.json", "expectedResults.json"}
        prompt = json.loads((p / "prompt.json").read_text(encoding="utf-8"))
        answer = json.loads((p / "expectedResults.json").read_text(encoding="utf-8"))
        assert prompt["testGroups"][0]["tests"] == [{"tcId": 1, "len": 0, "msg": "00"}]
        assert answer["testGroups"][0]["tests"] == [{"tcId": 1, "md": answers[bits]}]


@pytest.fixture(scope="module")
def regen_module() -> object:
    spec = importlib.util.spec_from_file_location(
        "read_guard_recipe", REPO / "scripts/regen_node_id_roster.py"
    )
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    original_path = sys.path[:]
    try:
        spec.loader.exec_module(module)
    finally:
        sys.path[:] = original_path
    return module


@pytest.mark.parametrize(
    ("source", "expected"),
    [
        (None, 1),
        ("OVERRIDE = True\n", 1),
        ("STUB_RECIPE_VERSION = 1\n", 1),
        ("STUB_RECIPE_VERSION = 2\n", 2),
        ("STUB_RECIPE_VERSION = True\n", None),
        ("STUB_RECIPE_VERSION = 3\n", None),
        ("STUB_RECIPE_VERSION = 1\nSTUB_RECIPE_VERSION = 2\n", None),
        ("STUB_RECIPE_VERSION = 1 + 1\n", None),
    ],
)
def test_tag_owns_its_stub_recipe(
    tmp_path: Path, source: str | None, expected: int | None, regen_module: object
) -> None:
    path = tmp_path / "src" / "pkcs11_check" / "core" / "nodeids.py"
    if source is not None:
        path.parent.mkdir(parents=True)
        path.write_text(source, encoding="utf-8")
    resolve = getattr(regen_module, "_stub_revision_for_worktree")
    if expected is None:
        with pytest.raises(ValueError, match="stub recipe"):
            resolve(tmp_path)
    else:
        assert resolve(tmp_path) == expected


@pytest.mark.parametrize("revision", [1, 2])
def test_roster_publisher_uses_and_records_target_recipe(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    regen_module: object,
    revision: int,
) -> None:
    worktree = tmp_path / "tagged-tree"
    package = worktree / "src" / "pkcs11_check"
    core = package / "core"
    core.mkdir(parents=True)
    (core / "nodeids.py").write_text(f"STUB_RECIPE_VERSION = {revision}\n", encoding="utf-8")
    cases = package / "testcases"
    cases.mkdir()
    (cases / "test_simple.py").write_text("def test_known(): pass\n", encoding="utf-8")
    seen = []
    known = "testcases/test_simple.py::test_known"

    def collect(*, repo_root: Path, stub_revision: int) -> nodeids.GuardCollection:
        assert repo_root == worktree
        seen.append(stub_revision)
        return nodeids.GuardCollection(
            ids=frozenset({known}),
            test_level_ids=frozenset({known}),
            files_collected=frozenset(),
            skips=(),
        )

    monkeypatch.setattr(nodeids, "collect_guard_ids", collect)
    monkeypatch.setenv("PYTHONPATH", "")
    out = tmp_path / "_node_id_roster.v9_9_9.json"
    publish = getattr(regen_module, "_collect_and_write")
    assert publish("v9.9.9", "f" * 40, worktree, out) == 0
    assert seen == [revision]
    published = json.loads(out.read_text(encoding="utf-8"))
    assert published["inputs"]["stub_revision"] == revision
    assert published["nodeids"] == [known]
    assert nodeids.load_rosters(str(out)) == {"v9.9.9": {known}}
