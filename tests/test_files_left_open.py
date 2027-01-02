"""A test process ends like any Python program: what nobody closed or removed, Python does.

It hides its objects from the garbage collector while the tests run (``gc.freeze``). But only the
collector sees at the end that nobody needs these files any more.
"""

from __future__ import annotations

import functools
import os
import subprocess
import sys
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest

from pkcs11_check import plugin
from pkcs11_check.core import fork_server, prepared_processes

_TEST = """
import tempfile
from used_by_the_test import say

class Circle:
    def __init__(self):
        self.me, self.file = self, open("left in a circle", "w")

circle = Circle()

def closure():
    def write(text):
        file.write(text)
        return write
    file = open("left in a closure", "w")
    return write

write = closure()

class Object:
    def __del__(self, open=open):
        with open("left by an object", "wb") as file:
            file.write(b"text")

class TestWithFiles:
    last = Object()
    file = open("left in a class", "w")
    temporary = tempfile.NamedTemporaryFile(dir=".", prefix="left over ")

    def test_it(self):
        for each in (self.file.write, circle.file.write, write, say):
            each("text")
"""
_USED = """
file = open("left in another module", "w")

def say(text):
    file.write(text)
"""
_LEFT = ["by an object", "in a circle", "in a class", "in a closure", "in another module"]


@pytest.fixture(params=["program", "copy"])
def start(request: Any, monkeypatch: pytest.MonkeyPatch) -> Iterator[Any]:
    """How a run starts a test process."""
    if request.param == "program":
        yield subprocess.Popen
        return
    if sys.platform != "linux":
        pytest.skip("a prepared process needs Linux")
    monkeypatch.delenv(fork_server.SWITCH_ENV, raising=False)
    server = fork_server.start_server(prepared_processes._IN_EACH_TEST_PROCESS, os.environ)
    assert server is not None
    yield functools.partial(fork_server.start, server)
    assert not server.failed
    server.close()


def test_a_test_process_leaves_what_any_program_leaves(start: Any, tmp_path: Path) -> None:
    left = []
    for name, each, is_of_a_run in (("plain", subprocess.Popen, ""), ("of a run", start, "1")):
        folder = tmp_path / name
        folder.mkdir()
        (folder / "test_open.py").write_text(_TEST, encoding="utf-8")
        (folder / "used_by_the_test.py").write_text(_USED, encoding="utf-8")
        command = [sys.executable, "-m", "pytest", "-q", "-p", "no:cacheprovider", "test_open.py"]
        env = os.environ | {plugin.UNIT_CHILD_ENV: is_of_a_run}
        with each(command, env=env, cwd=folder, stdout=subprocess.PIPE, text=True) as process:
            assert "1 passed" in process.communicate(timeout=60)[0]
        left.append({file.name: file.read_text(encoding="utf-8") for file in folder.glob("left *")})
    assert left[0] == {f"left {each}": "text" for each in _LEFT}
    assert left[1] == left[0]
