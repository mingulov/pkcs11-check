"""A split-only declaration: whole file, exact IDs, one stream per source, no guesses."""

from __future__ import annotations

import json
from pathlib import Path, PurePath, PurePosixPath, PureWindowsPath
from types import SimpleNamespace
from typing import Any

import pytest

from pkcs11_check.core import file_runner
from pkcs11_check.core.shard_execution import ALLOWED_NODEIDS_ENV, ShardAdmissionError
from pkcs11_check.core.vector_dispatch import (
    INVALID_SPLIT,
    SPLIT_STREAM,
    SPLIT_SUFFIX,
    SUFFIX,
    guard_split_items,
    split_declarations,
    split_token,
    vector_declarations,
    write_split_scope,
)
from pkcs11_check.core.vector_partition import SPLIT_MARK, VECTOR_MARK
from pkcs11_check.markers import MARKER_DEFINITIONS
from tests.test_shard_execution import _binding

FILE = "kat/test_curves.py"


def item(case: str, vec: Any = None, *marks: Any, params: dict[str, Any] | None = None) -> Any:
    marks = marks or (pytest.mark.split_vectors(stream="_curve"),)
    values = {"vec_id": case, "vec": vec} if params is None else params
    return SimpleNamespace(
        nodeid=f"{FILE}::test_verify[{case}]",
        callspec=SimpleNamespace(id=case, params=values),
        iter_markers=lambda name=None: [
            m.mark for m in marks if name is None or m.mark.name == name
        ],
    )


def token(case: Any) -> str:
    return split_token(case, case.nodeid)


def test_the_marker_is_registered_for_every_run() -> None:
    assert SPLIT_MARK in {m.name for m in MARKER_DEFINITIONS}


def test_token_names_the_stream_of_the_case() -> None:
    assert token(item("a.json:tc1", {"_curve": "k1"})) == SPLIT_STREAM + "k1"


@pytest.mark.parametrize(
    "bad",
    [
        item("a.json:tc1", {"_curve": "k1"}, pytest.mark.split_vectors),
        item("v1", None, pytest.mark.split_vectors),
        item("a.json:tc1", {}),
        item("a.json:tc1", {"_curve": ""}),
        item("a.json:tc1", {"_curve": None}),
        item("a.json:tc1", {"_curve": 256}),
        item("a.json:tc1", ["_curve"]),
        item("a.json:tc1", params={"vec_id": "a.json:tc1"}),
        item("a.json:tc1", {"_curve": "k1"}, pytest.mark.split_vectors(stream=None)),
        item("a.json:tc1", {"_curve": "k1"}, pytest.mark.split_vectors(streams="_curve")),
        item("a.json:tc1", {"_curve": "k1"}, pytest.mark.split_vectors("_curve")),
        item(
            "a.json:tc1",
            {"_curve": "k1"},
            pytest.mark.split_vectors(stream="_curve"),
            pytest.mark.split_vectors,
        ),
        item("alias", params={"vec_id": "a.json:tc1", "vec": {"_curve": "k1"}}),
        item("NOTSET", params={"vec_id": None}),
    ],
)
def test_an_unusable_declaration_is_named_invalid(bad: Any) -> None:
    assert token(bad) == INVALID_SPLIT


def form(case: str, *marks: str, file: str = FILE) -> tuple[str, str, str, tuple[str, ...]]:
    return (f"{file}::test_verify[{case}]", "", "", marks)


def of(stream: str, *more: str) -> tuple[str, ...]:
    return (SPLIT_MARK, SPLIT_STREAM + stream, *more)


def test_declarations_give_one_compact_map_per_file() -> None:
    forms = [
        form("a.json:tc1", *of("k1")),
        form("b.json:tc1", *of("k1")),
        form("a.json:tc2", *of("k1")),
        form("c.json:tc1", *of("p521")),
        form("a.json:tc1", *of("a.json"), file="kat/test_per_file.py"),
        form("b.json:tc1", *of("b.json"), file="kat/test_per_file.py"),
        form("v1", VECTOR_MARK, file="kat/test_audited.py"),
        form("v1", file="kat/test_whole.py"),
    ]
    assert split_declarations(forms) == {
        FILE: {"a.json": "k1", "b.json": "k1", "c.json": "p521"},
        "kat/test_per_file.py": {"a.json": "a.json", "b.json": "b.json"},
    }
    # The permission to split never enters the audited set.
    assert vector_declarations(forms) == {"kat/test_audited.py"}


@pytest.mark.parametrize(
    "forms,reason",
    [
        ([form("a.json:tc1", *of("k1")), form("a.json:tc2", *of("p521"))], "two streams"),
        ([form("a.json:tc1", *of("k1")), form("b.json:tc1", *of(""))], "invalid"),
        ([form("b.json:tc1", *of(""))], "invalid"),
        ([form("a.json:tc1", *of("k1")), form("a.json:tc2")], "partial"),
        ([form("tc1", *of("k1"))], "source"),
        ([form("a.json:tc1", SPLIT_MARK)], "invalid"),
        ([form("a.json:tc1", SPLIT_MARK, INVALID_SPLIT)], "invalid"),
        ([form("a.json:tc1", *of("k1", "stateful"))], "invalid"),
        ([form("a.json:tc1", *of("k1", "subprocess_per_test"))], "invalid"),
        ([form("a.json:tc1", *of("k1", VECTOR_MARK))], "invalid"),
        ([(f"{FILE}::test_plain", "", "", of("k1"))], "stable bracketed ID"),
    ],
)
def test_ambiguous_or_partial_declarations_are_refused(forms: list[Any], reason: str) -> None:
    with pytest.raises(ValueError, match=reason):
        split_declarations(forms)


# --- the child's own check of one whole-file launch ---------------------------------

CASES = {"a.json:tc1": "k1", "a.json:tc2": "k1", "c.json:tc1": "p521", "b.json:tc9": "k1"}
ITEMS = [item(case, {"_curve": curve}) for case, curve in CASES.items()]
IDS = [i.nodeid for i in ITEMS]
STREAMS = {"a.json": "k1", "b.json": "k1", "c.json": "p521"}


def scope(tmp_path: Path, assigned: list[str], streams: Any = STREAMS) -> Path:
    path = tmp_path / "scope.split.json"
    write_split_scope(path, tuple(IDS), tuple(assigned), streams)
    return path


def test_child_accepts_its_stream_and_a_retry_of_the_rest(tmp_path: Path) -> None:
    mine = [n for n, s in zip(IDS, CASES.values(), strict=True) if s == "k1"]
    path = scope(tmp_path, mine)
    kept = [i for i in ITEMS if i.nodeid in mine]
    unselected = item("z.json:tc1", {"_curve": "p224"})
    guard_split_items(path, [*ITEMS, unselected], final=False)
    guard_split_items(path, kept, final=True)
    done = {IDS[0], IDS[2]}
    guard_split_items(path, kept[1:], final=True, deselected=done)


@pytest.mark.parametrize(
    "items,streams",
    [
        (ITEMS[:-1], STREAMS),
        ([*ITEMS, ITEMS[0]], STREAMS),
        ([*ITEMS[:-1], item("b.json:tc9", {"_curve": "p521"})], STREAMS),
        ([*ITEMS[:-1], item("b.json:tc9", {})], STREAMS),
        ([*ITEMS, item("d.json:tc1", {"_curve": "k1"}, pytest.mark.kat)], STREAMS),
        (ITEMS, {**STREAMS, "b.json": "k1-other"}),
        (ITEMS, {**STREAMS, "d.json": "k1"}),
        (ITEMS, None),
    ],
    ids=[
        "case-vanished",
        "repeated",
        "case-changed-stream",
        "stream-unusable",
        "file-no-longer-whole",
        "plan-names-another-stream",
        "plan-names-an-absent-source",
        "plan-names-no-stream",
    ],
)
def test_child_refuses_drift_before_filters(tmp_path: Path, items: list[Any], streams: Any) -> None:
    with pytest.raises(ValueError):
        guard_split_items(scope(tmp_path, IDS, streams), items, final=False)


def test_child_refuses_any_other_final_selection(tmp_path: Path) -> None:
    path = scope(tmp_path, IDS[:2])
    for items, done in (
        (ITEMS[:1], set()),
        (ITEMS[:3], set()),
        (ITEMS[:2], {IDS[0]}),
        ([ITEMS[0], ITEMS[0]], {IDS[1]}),
        ([], {IDS[0]}),
    ):
        with pytest.raises(ValueError, match="changed"):
            guard_split_items(path, items, final=True, deselected=done)


@pytest.mark.parametrize(
    "change",
    [
        {"schema": 2},
        {"schema": True},
        {"extra": 1},
        {"parent": []},
        {"assigned": ["elsewhere.py::test[v]"]},
        {"assigned": [IDS[0], IDS[0]]},
        {"streams": []},
    ],
)
def test_child_refuses_a_damaged_scope(tmp_path: Path, change: dict[str, Any]) -> None:
    path = scope(tmp_path, IDS)
    path.write_text(json.dumps({**json.loads(path.read_bytes()), **change}), encoding="utf-8")
    with pytest.raises(ValueError):
        guard_split_items(path, ITEMS, final=False)


# --- the runner's scope for each kind of launch -------------------------------------


@pytest.mark.parametrize("root", [PureWindowsPath(r"C:\work\stubs"), PurePosixPath("/work/stubs")])
def test_only_a_whole_file_launch_proves_the_planned_file(tmp_path: Path, root: PurePath) -> None:
    file = root / "kat" / "test_curves.py"
    nodes = tuple(f"{file.as_posix()}::test_verify[{case}]" for case in CASES)
    unit = nodes[0]
    binding = _binding(
        tmp_path,
        attempt_dir=tmp_path,
        raw_nodeids_by_file=((str(file), nodes[:2]), (unit, (unit,))),
        split_parents=((str(file), nodes, tuple(sorted(STREAMS.items()))),),
    )
    env: dict[str, str] = {}
    file_runner._apply_shard_allowlist_env(env, binding, str(file))
    path = Path(env[ALLOWED_NODEIDS_ENV])
    # The name must never select the audited scope.
    assert path.name.endswith(SPLIT_SUFFIX) and not path.name.endswith(SUFFIX)
    assert json.loads(path.read_bytes()) == {
        "schema": 1,
        "parent": list(nodes),
        "assigned": list(nodes[:2]),
        "streams": STREAMS,
    }
    file_runner._apply_shard_allowlist_env(env, binding, str(file), whole_file=False)
    confirmation = Path(env[ALLOWED_NODEIDS_ENV])
    assert confirmation.suffix == ".txt"
    assert confirmation.read_text(encoding="utf-8").splitlines() == list(nodes[:2])
    file_runner._apply_shard_allowlist_env(env, binding, unit)
    assert Path(env[ALLOWED_NODEIDS_ENV]).read_text(encoding="utf-8") == unit + "\n"


S = (("a.json", "k1"),)


@pytest.mark.parametrize(
    "parents,vectors",
    [
        ((("a/test_x.py", ("one",), S), ("a/test_x.py", ("two",), S)), ()),
        ((("a/test_x.py", ("one",), S),), (("a/test_x.py", ("one",)),)),
        ((("a/test_x.py", (), S),), ()),
        ((("a/test_x.py", ("one",), None),), ()),
        ((("a/test_x.py", ("one",), ()),), ()),
        ((("a/test_x.py", ("one",)),), ()),
    ],
)
def test_split_parent_binding_is_validated(tmp_path: Path, parents: Any, vectors: Any) -> None:
    with pytest.raises(ShardAdmissionError, match="split parent"):
        _binding(tmp_path, split_parents=parents, vector_parents=vectors)
