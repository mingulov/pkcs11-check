"""A report file that does not fit on the disk keeps its old content, never a part of the new."""

from __future__ import annotations

import ast
import builtins
import errno
import io
import json
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest

from pkcs11_check.cli import test_cmd
from pkcs11_check.core import _report_records, _report_writers

SRC = Path(__file__).parents[1] / "src" / "pkcs11_check"
OLD_JUNIT = '<testsuite name="old" tests="1" errors="0"><testcase name="a" /></testsuite>\n'
PAYLOAD: dict[str, Any] = {"summary": {"passed": 1}, "units": []}


def _fill_the_disk(monkeypatch: pytest.MonkeyPatch, folder: Path) -> None:
    """Every write below ``folder`` stores half of its data and then finds the disk full."""
    real_open = io.open

    def _open(file: Any, mode: str = "r", *args: Any, **kwargs: Any) -> Any:
        stream = real_open(file, mode, *args, **kwargs)
        if isinstance(file, int) or not set(mode) & set("wax"):
            return stream
        if not Path(file).is_relative_to(folder):
            return stream
        real_write = stream.write

        def _write(data: Any) -> int:
            real_write(data[: len(data) // 2])
            raise OSError(errno.ENOSPC, "no space left")

        stream.write = _write
        return stream

    monkeypatch.setattr(io, "open", _open)
    monkeypatch.setattr(builtins, "open", _open)


def _late_end(path: Path) -> None:
    test_cmd._add_late_end(Path("m.so"), 1, "changed its exit code", "json", str(path), None, True)


WRITERS: list[tuple[str, str, Callable[[Path], None]]] = [
    (
        "results.json",
        json.dumps({"summary": {}, "units": [{"target": "a"}]}),
        _late_end,
    ),
    (
        "quality.json",
        "{}\n",
        lambda path: _report_records.write_quality_json_report(path, PAYLOAD),
    ),
    (
        "junit.xml",
        OLD_JUNIT,
        lambda path: _report_writers.write_junit_from_results_payload(path, PAYLOAD),
    ),
    (
        "junit.xml",
        OLD_JUNIT,
        lambda path: _report_writers.append_junit_incomplete_case(path, "ended early"),
    ),
]


@pytest.mark.parametrize(("name", "old", "write"), WRITERS)
def test_full_disk_keeps_the_old_report(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    name: str,
    old: str,
    write: Callable[[Path], None],
) -> None:
    report = tmp_path / name
    report.write_text(old, encoding="utf-8")
    _fill_the_disk(monkeypatch, tmp_path)
    with pytest.raises(OSError, match="no space left"):
        write(report)
    monkeypatch.undo()
    assert report.read_text(encoding="utf-8") == old
    assert list(tmp_path.iterdir()) == [report]


#: Names that the report writers give to the path of a report file.
_REPORT_PATHS = {
    "results",
    "results_path",
    "coverage_path",
    "provisioning_path",
    "outcomes_path",
    "diagnostics_path",
}


@pytest.mark.parametrize("module", ["cli/test_cmd.py", "core/merge.py", "core/file_runner.py"])
def test_no_report_file_is_written_in_place(module: str) -> None:
    tree = ast.parse((SRC / module).read_text(encoding="utf-8"))
    found = []
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call) or not isinstance(node.func, ast.Attribute):
            continue
        if node.func.attr != "write_text":
            continue
        target = node.func.value
        named = isinstance(target, ast.Name) and target.id in _REPORT_PATHS
        # output_dir / "results.json"; a staging folder is renamed into place as a whole.
        joined = isinstance(target, ast.BinOp) and ast.unparse(target.left) == "output_dir"
        if named or joined:
            found.append(f"{module}:{node.lineno}")
    assert found == []
