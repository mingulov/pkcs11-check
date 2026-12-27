"""The tool runs with a Python that was built without optional parts, as on a small device.

Buildroot, for example, leaves ``ssl`` out unless somebody asks for it.
"""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path

import pytest

from pkcs11_check.core._durability_proc import (
    _incarnation_alive,
    _terminate_verified,
    birth_token_for_pid,
)

ROOT = Path(__file__).resolve().parents[1] / "src" / "pkcs11_check"
OPTIONAL = ("_ssl", "_sqlite3", "_lzma", "_bz2", "_curses", "_tkinter", "readline", "_dbm", "_gdbm")

_WITHOUT = f"""
import sys

class Missing:
    def find_spec(self, name, path=None, target=None):
        if name in {OPTIONAL!r}:
            raise ModuleNotFoundError(f"No module named {{name!r}}", name=name)

sys.meta_path.insert(0, Missing())
"""


def _run(code: str, *args: str, cwd: Path | None = None) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, "-c", _WITHOUT + code, *args],
        capture_output=True,
        encoding="utf-8",
        cwd=cwd,
    )


def test_every_command_can_be_loaded() -> None:
    names = sorted(
        path.relative_to(ROOT.parent).with_suffix("").as_posix().replace("/", ".")
        for folder in ("cli", "core", "raw", "report", "scenario")
        for path in (ROOT / folder).rglob("*.py")
        if path.name not in ("__init__.py", "__main__.py")
    )
    assert "pkcs11_check.cli.fetch_cmd" in names
    done = _run("import importlib\nfor name in sys.argv[1:]: importlib.import_module(name)", *names)
    assert done.returncode == 0, done.stderr[-2000:]


@pytest.mark.parametrize("command", ["test", "doctor", "info"])
def test_a_command_gets_as_far_as_the_module(tmp_path: Path, command: str) -> None:
    (tmp_path / "m.so").write_bytes(b"no library")
    code = "from pkcs11_check.cli.app import main\nsys.argv[0] = 'pkcs11-check'\nmain()"
    done = _run(code, command, "--module", "m.so", cwd=tmp_path)
    assert "Traceback" not in done.stderr + done.stdout, done.stderr[-2000:]
    assert done.returncode in (1, 2, 3)


@pytest.mark.skipif(not sys.platform.startswith("linux"), reason="pidfd is a part of Linux")
@pytest.mark.parametrize("missing", ["os.pidfd_open", "signal.pidfd_send_signal"])
def test_a_process_is_watched_without_pidfd(monkeypatch: pytest.MonkeyPatch, missing: str) -> None:
    """Python has no ``pidfd_open`` if it was built with the headers of an old kernel."""
    monkeypatch.delattr(missing)
    child = subprocess.Popen([sys.executable, "-c", "input()"], stdin=subprocess.PIPE)
    try:
        birth = birth_token_for_pid(child.pid)
        assert birth is not None and _incarnation_alive(child.pid, birth)
        # Its number could belong to another process by now, so it gets no signal.
        assert not _terminate_verified(child.pid, birth, 1)
    finally:
        child.kill()
        child.communicate()
    assert not _incarnation_alive(child.pid, birth)
