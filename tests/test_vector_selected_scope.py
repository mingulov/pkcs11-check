"""A divisibility declaration belongs to one physical file, not to the universe."""

from __future__ import annotations

from pathlib import Path

import pytest

from pkcs11_check.core.shard_plan import load_shard_plan
from tests.test_vector_shard_cli import (
    FILE,
    IDS,
    SOURCE,
    make_plan,
)
from tests.test_vector_shard_cli import (
    _planner_env as _planner_env,
)
from tests.test_vector_shard_cli import (
    arithmetic as arithmetic,
)

EMPTY = """import pytest
@pytest.mark.independent_vector
@pytest.mark.parametrize("vec_id", [], ids=str)
def test_empty(vec_id,p11_vector):
    raise AssertionError("an empty family has no executable case")
"""
ORDINARY = "def test_control():\n    assert 20 + 22 == 42\n"


@pytest.mark.parametrize("match,k", [("test_control", 1), ("test_sum", 3)])
def test_unselected_placeholder_does_not_invalidate_other_files(
    arithmetic: dict[str, Path], match: str, k: int
) -> None:
    root = arithmetic["tree"]
    (root / "test_empty.py").write_text(EMPTY, encoding="utf-8")
    (root / "test_control.py").write_text(ORDINARY, encoding="utf-8")
    result = make_plan(arithmetic, "--match", match, k=k)
    assert result.exit_code == 0, result.output
    verified = load_shard_plan(arithmetic["root"] / "plan", testcases_root=root)
    assert len(verified.eligible) == len(IDS) + 2
    assert any(n.startswith("test_empty.py::") for n in verified.eligible)
    assert (
        verified.selected
        == verified.admitted
        == (IDS if k > 1 else ("test_control.py::test_control",))
    )
    assert verified.vector_files == ((FILE,) if k > 1 else ())


@pytest.mark.parametrize("kind", ["empty", "hidden-empty", "hidden-atomic", "hidden-protected"])
def test_selected_file_still_requires_whole_declaration(
    arithmetic: dict[str, Path], kind: str
) -> None:
    root = arithmetic["tree"]
    if kind == "empty":
        (root / "test_empty.py").write_text(EMPTY, encoding="utf-8")
        match = "test_empty"
    else:
        suffix = {
            "hidden-empty": EMPTY,
            "hidden-atomic": ORDINARY,
            "hidden-protected": """
@pytest.mark.independent_vector
@pytest.mark.stateful
@pytest.mark.parametrize("vec_id", ["case1"],ids=str)
def test_chain(vec_id,p11_vector):
    assert vec_id=="case1"
""",
        }[kind]
        (root / FILE).write_text(SOURCE + "\n" + suffix, encoding="utf-8")
        match = "v0"
    result = make_plan(arithmetic, "--match", match, k=1)
    assert result.exit_code == 2, result.output
    assert "vector" in result.output.lower()
    assert not (arithmetic["root"] / "plan").exists()
