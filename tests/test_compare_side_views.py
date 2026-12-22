"""S101 guards: side-view incompleteness survives row position and direction."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from pkcs11_check.cli.app import app
from tests._plain_cli_runner import PIPED, PlainCliRunner

runner = PlainCliRunner()


def _write(path: Path, units: list[dict[str, Any]], summary: dict[str, Any]) -> None:
    path.write_text(
        json.dumps(
            {
                "tool": "pkcs11-check",
                "kind": "test-run",
                "provenance": {"framework": {"version": "v1"}},
                "summary": summary,
                "units": units,
            }
        ),
        encoding="utf-8",
    )


def _compare(a: Path, b: Path) -> dict[str, Any]:
    result = PIPED.invoke(app, ["compare-results", str(a), str(b), "--output", "json"])
    assert result.exit_code in (0, 1), result.output
    return json.loads(result.output)


def _unit(target: str, **extra: Any) -> dict[str, Any]:
    return {"target": target, "status": "passed", **extra}


def test_unverified_unit_first_or_last_marks_its_side_incomplete(
    tmp_path: Path,
) -> None:
    clean = tmp_path / "clean.json"
    _write(clean, [_unit("t.py")], {"passed": 1, "total": 1})
    for position in ("first", "last"):
        flagged = _unit("t.py::test_x", completion_verified=False)
        other = _unit("t.py::test_y")
        units = [flagged, other] if position == "first" else [other, flagged]
        suspect = tmp_path / f"suspect-{position}.json"
        _write(suspect, units, {"passed": 2, "total": 2})
        as_current = _compare(clean, suspect)
        assert as_current["incomplete_by_side"]["current"] is True
        assert as_current["incomplete_by_side"]["baseline"] is False
        as_baseline = _compare(suspect, clean)
        assert as_baseline["incomplete_by_side"]["baseline"] is True
        assert as_baseline["incomplete_by_side"]["current"] is False


def test_summary_incomplete_flag_marks_side(tmp_path: Path) -> None:
    clean = tmp_path / "clean.json"
    _write(clean, [_unit("t.py")], {"passed": 1, "total": 1})
    suspect = tmp_path / "suspect.json"
    _write(
        suspect,
        [_unit("t.py")],
        {"passed": 1, "total": 1, "incomplete": True},
    )
    out = _compare(suspect, clean)
    assert out["incomplete_by_side"]["baseline"] is True
    assert out["incomplete"] is True


def test_same_path_for_both_sides(tmp_path: Path) -> None:
    only = tmp_path / "only.json"
    _write(only, [_unit("t.py")], {"passed": 1, "total": 1})
    out = _compare(only, only)
    assert out["incomplete_by_side"] == {"baseline": False, "current": False}
    assert out["tool_version"] == {"baseline": "v1", "current": "v1"}


def test_replacement_between_invocations_is_seen(tmp_path: Path) -> None:
    a = tmp_path / "a.json"
    b = tmp_path / "b.json"
    _write(a, [_unit("t.py")], {"passed": 1, "total": 1})
    _write(b, [_unit("t.py")], {"passed": 1, "total": 1})
    first = _compare(a, b)
    assert first["incomplete"] is False
    _write(
        a,
        [_unit("t.py", completion_verified=False)],
        {"passed": 1, "total": 1},
    )
    second = _compare(a, b)
    assert second["incomplete_by_side"]["baseline"] is True
