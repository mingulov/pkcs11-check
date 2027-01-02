"""What a test process does around each of its tests, and what the others see of it."""

from __future__ import annotations

import gc
import json
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from pkcs11_check import plugin
from pkcs11_check.core import child_progress


@pytest.fixture
def progress(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Any:
    path = tmp_path / "progress"
    monkeypatch.setenv(child_progress.PROGRESS_ENV, str(path))
    child_progress.begin()
    yield path
    child_progress.end()


def test_a_shorter_text_leaves_nothing_of_the_longer_one(progress: Path) -> None:
    for name in ("test_a.py::test_" + "x" * 3000, "test_a.py::t", "é" * 400, "b"):
        child_progress.note_test(name)
        raw = progress.read_bytes()
        assert json.loads(raw)["nodeid"] == name
        assert raw.count(b"\n") == 1
        said = child_progress.read_progress(progress)
        assert said is not None
        assert said["nodeid"] == name


class _Writer:
    """A terminal writer with a buffer, as far as the plugin uses it."""

    def __init__(self) -> None:
        self.waiting = ""
        self.sent: list[str] = []

    def write(self, text: str) -> None:
        self.waiting += text
        self.flush()

    def flush(self) -> None:
        self.sent.append(self.waiting)
        self.waiting = ""


def test_the_output_goes_out_in_portions_and_complete(monkeypatch: pytest.MonkeyPatch) -> None:
    now = [100.0]
    monkeypatch.setattr(plugin.time, "monotonic", lambda: now[0])
    writer = _Writer()
    manager = SimpleNamespace(get_plugin=lambda _name: SimpleNamespace(_tw=writer))
    config: Any = SimpleNamespace(pluginmanager=manager, getoption=lambda _name: "fd")
    with pytest.raises(KeyboardInterrupt), plugin._output_in_portions(config):
        for _ in range(100):
            writer.write(".")
            now[0] += 0.01
        raise KeyboardInterrupt
    assert "".join(writer.sent) == "." * 100
    assert len(writer.sent) <= 6
    writer.write("after")
    assert writer.sent[-1] == "after"


def test_what_tests_print_themselves_stays_in_its_place() -> None:
    """With ``-s`` it goes to the same terminal, between the dots."""
    writer = _Writer()
    manager = SimpleNamespace(get_plugin=lambda _name: SimpleNamespace(_tw=writer))
    config: Any = SimpleNamespace(pluginmanager=manager, getoption=lambda _name: "no")
    with plugin._output_in_portions(config):
        for _ in range(3):
            writer.write(".")
            assert writer.waiting == ""


def test_only_a_process_for_one_file_freezes_its_objects(monkeypatch: pytest.MonkeyPatch) -> None:
    """In a process that goes on afterwards, frozen objects would never be freed."""
    frozen: list[bool] = []
    monkeypatch.setattr(gc, "freeze", lambda: frozen.append(True))
    config = SimpleNamespace(getoption=lambda *_a, **_k: True)
    session: Any = SimpleNamespace(items=[], config=config)
    monkeypatch.delenv(plugin.UNIT_CHILD_ENV, raising=False)
    plugin.pytest_collection_finish(session)
    assert frozen == []
    monkeypatch.setenv(plugin.UNIT_CHILD_ENV, "1")
    plugin.pytest_collection_finish(session)
    assert frozen == [True]
