"""Feedback stays local and is suggested only for an unexpected CLI exception."""

from __future__ import annotations

import os
import re
import subprocess
import sys
from pathlib import Path

import pytest

from pkcs11_check import __version__

_ROOT = Path(__file__).resolve().parents[1]
_URL = "https://github.com/mingulov/pkcs11-check/blob/main/FEEDBACK.md"
_HINT = "Unexpected CLI error. Run 'pkcs11-check feedback' for reporting instructions."


def test_feedback_is_offline_and_ignores_the_working_directory(tmp_path: Path) -> None:
    (tmp_path / "FEEDBACK.md").write_text("Wrong project", encoding="utf-8")
    probe = """
import os, sys

def guard(event, args):
    if event.startswith("socket.") or event in ("subprocess.Popen", "os.system", "webbrowser.open"):
        os._exit(97)
    if event in ("os.rename", "os.remove", "os.mkdir"):
        os._exit(98)
    if event == "open" and args[2] & (os.O_WRONLY | os.O_RDWR | os.O_CREAT):
        os._exit(98)

sys.addaudithook(guard)
from pkcs11_check.cli.app import main
sys.argv = ["pkcs11-check", "feedback"]
main()
"""
    proc = subprocess.run(
        [sys.executable, "-B", "-c", probe],
        cwd=tmp_path,
        env={**os.environ, "PYTHONIOENCODING": "utf-8"},
        capture_output=True,
        encoding="utf-8",
        check=False,
    )
    assert proc.returncode == 0, proc.stderr
    expected = (_ROOT / "FEEDBACK.md").read_text(encoding="utf-8")
    assert proc.stdout == f"pkcs11-check {__version__}\n\n{expected}"
    assert proc.stderr == ""
    assert _URL in expected
    assert all(url.startswith("https://") for url in re.findall(r"\]\(([^)]+)\)", expected))


@pytest.mark.parametrize("bundled", [True, False])
def test_install_into_another_projects_src_never_uses_its_guide(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, bundled: bool
) -> None:
    from pkcs11_check.cli import _feedback

    monkeypatch.chdir(tmp_path)
    (tmp_path / "pyproject.toml").write_text('[project]\nname = "another"', encoding="utf-8")
    (tmp_path / "FEEDBACK.md").write_text("Wrong project", encoding="utf-8")
    package = tmp_path / "src" / "pkcs11_check"
    package.mkdir(parents=True)
    if bundled:
        (package / "FEEDBACK.md").write_text("Bundled guide", encoding="utf-8")
    monkeypatch.setattr(_feedback, "files", lambda name: package)
    assert _feedback.guide().strip() == ("Bundled guide" if bundled else _URL)


def test_unreadable_resources_still_show_the_url(monkeypatch: pytest.MonkeyPatch) -> None:
    from pkcs11_check.cli import _feedback

    def denied(name: str) -> Path:
        raise PermissionError(name)

    monkeypatch.setattr(_feedback, "files", denied)
    assert _feedback.guide().strip() == _URL


@pytest.mark.parametrize(
    ("failure", "code", "hint"),
    [
        ("RuntimeError('unexpected')", 1, True),
        ("OSError('out of space')", 1, False),
        ("SystemExit(2)", 2, False),
        ("KeyboardInterrupt()", 130, False),
    ],
)
def test_feedback_hint_on_internal_error_only(failure: str, code: int, hint: bool) -> None:
    probe = f"""
import sys
from pkcs11_check.cli import _feedback, app
def fail():
    raise {failure}
_feedback.guide = fail
sys.argv = ["pkcs11-check", "feedback"]
app.main()
"""
    proc = subprocess.run(
        [sys.executable, "-c", probe], capture_output=True, encoding="utf-8", check=False
    )
    assert proc.returncode == code
    assert proc.stdout == ""
    assert proc.stderr.count(_HINT) == int(hint)
    if hint:
        assert "Traceback (most recent call last)" in proc.stderr
        assert "RuntimeError: unexpected" in proc.stderr
