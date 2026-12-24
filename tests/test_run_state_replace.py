"""Saving the state of a run waits for a program that reads the file at that moment."""

from __future__ import annotations

import errno
import json
import os
import sys
import threading
import time
from pathlib import Path
from typing import Any

import pytest

from pkcs11_check import provenance
from pkcs11_check.cli import test_cmd
from pkcs11_check.core import _file_replace
from pkcs11_check.core._run_state import FileRunState, save_run_state


def _state() -> FileRunState:
    return FileRunState(fingerprint="f", units=[], results=[])


def test_a_reader_does_not_end_the_run(tmp_path: Path) -> None:
    """Real on Windows, where the open file cannot be replaced; elsewhere it always could."""
    path = tmp_path / "state.json"
    path.write_text("{}", encoding="utf-8")
    opened = threading.Event()

    def read() -> None:
        with path.open(encoding="utf-8"):
            opened.set()
            time.sleep(0.4)

    reader = threading.Thread(target=read)
    reader.start()
    opened.wait()
    save_run_state(path, _state())
    reader.join()
    assert json.loads(path.read_text(encoding="utf-8"))["fingerprint"] == "f"
    assert [entry.name for entry in tmp_path.iterdir()] == ["state.json"]


@pytest.fixture
def refusals(monkeypatch: pytest.MonkeyPatch) -> list[OSError]:
    """os.replace raises these in turn, then works."""
    pending: list[OSError] = []
    real = os.replace

    def replace(source: Any, target: Any) -> None:
        if pending:
            raise pending.pop()
        real(source, target)

    monkeypatch.setattr(os, "replace", replace)
    monkeypatch.setattr(_file_replace.time, "sleep", lambda _seconds: None)
    return pending


def _swap(tmp_path: Path) -> str:
    source, target = tmp_path / "new", tmp_path / "old"
    source.write_text("new", encoding="utf-8")
    target.write_text("old", encoding="utf-8")
    _file_replace.replace_when_free(source, target)
    return target.read_text(encoding="utf-8")


def test_a_short_refusal_is_tried_again(
    tmp_path: Path, refusals: list[OSError], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(sys, "platform", "win32")
    refusals.extend(PermissionError(errno.EACCES, "in use") for _ in range(39))
    assert _swap(tmp_path) == "new"


def test_a_lasting_refusal_is_reported(
    tmp_path: Path, refusals: list[OSError], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(sys, "platform", "win32")
    refusals.extend(PermissionError(errno.EACCES, "in use") for _ in range(40))
    with pytest.raises(PermissionError):
        _swap(tmp_path)


def test_other_errors_are_reported_at_once(tmp_path: Path, refusals: list[OSError]) -> None:
    refusals.extend(OSError(errno.ENOSPC, "full") for _ in range(2))
    with pytest.raises(OSError, match="full"):
        _swap(tmp_path)
    assert len(refusals) == 1


def test_results_in_use_for_a_moment_keep_their_run_block(
    tmp_path: Path, refusals: list[OSError], monkeypatch: pytest.MonkeyPatch
) -> None:
    """A virus scanner opens results.json as soon as it is written."""
    monkeypatch.setattr(sys, "platform", "win32")
    results = tmp_path / "results.json"
    results.write_text("{}", encoding="utf-8")
    refusals.extend(PermissionError(errno.EACCES, "in use") for _ in range(4))
    warnings: list[str] = []
    block = test_cmd._stamp_completed_run(
        results_path=results,
        state_file=tmp_path / "state.json",
        clock=provenance.RunClock(
            started_at="2026-01-01T00:00:00Z",
            mono_start=100.0,
            mode="fresh",
            isolation="file",
            selection={},
        ),
        finished_at="2026-01-01T00:00:05Z",
        mono_end=105.0,
        on_warning=warnings.append,
    )
    assert block is not None and not warnings and not refusals
    assert json.loads(results.read_text(encoding="utf-8"))["run"] == block


def test_a_result_that_does_not_fit_leaves_the_old_file(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    results = tmp_path / "results.json"
    results.write_text("old", encoding="utf-8")
    real = Path.write_text

    def full(self: Path, data: str, *args: Any, **kwargs: Any) -> int:
        real(self, data[: len(data) // 2], *args, **kwargs)
        raise OSError(errno.ENOSPC, "No space left on device")

    monkeypatch.setattr(Path, "write_text", full)
    with pytest.raises(OSError, match="No space"):
        _file_replace.write_whole_text(results, "a new text")
    assert results.read_text(encoding="utf-8") == "old"
    assert list(tmp_path.iterdir()) == [results]


def test_a_new_result_keeps_links_and_permissions(tmp_path: Path) -> None:
    results, second = tmp_path / "results.json", tmp_path / "second.json"
    results.write_text("old", encoding="utf-8")
    results.chmod(0o600)
    mode = results.stat().st_mode
    _file_replace.write_whole_text(results, "new")
    assert (results.read_text(encoding="utf-8"), results.stat().st_mode) == ("new", mode)
    os.link(results, second)
    _file_replace.write_whole_text(results, "both")
    assert second.read_text(encoding="utf-8") == "both"
