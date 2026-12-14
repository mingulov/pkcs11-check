"""Tracked-inventory eligibility and filename spelling, over inert git replies.

The gate under test decides whether git-tracked enumeration may proceed at
all, and the three inventory readers must preserve odd filenames verbatim.
All git output here is synthetic: no repository state is consulted beyond
the real checkout that lets the modules import.
"""

from __future__ import annotations

import os
import subprocess
from types import SimpleNamespace
from typing import Any

import pytest

from tests import _git_guard as gate
from tests import test_naming_conventions as naming
from tests import test_self_contained as self_contained

ANCHORS = ("pyproject.toml", "tests/_git_guard.py")


def _as_git_would_print(path: str) -> str:
    """Quote one path the way plain (non-NUL) git output does."""
    if path.isascii():
        return path
    octets = "".join(f"\\{byte:03o}" if byte >= 128 else chr(byte) for byte in path.encode())
    return f'"{octets}"'


def _install_git_double(
    monkeypatch: pytest.MonkeyPatch,
    entries: tuple[str, ...],
    *,
    inside_work_tree: bool = True,
    git_present: bool = True,
    failure: str = "",
) -> None:
    """Answer rev-parse/ls-files for every module currently shelling out."""

    def fake_run(argv: list[str], **kwargs: Any) -> Any:
        assert argv[0] == "git"
        assert kwargs.get("cwd") == gate.REPO_ROOT
        if argv[1] == "rev-parse":
            assert "--is-inside-work-tree" in argv
            verdict = "true\n" if inside_work_tree else "false\n"
            return subprocess.CompletedProcess(argv, 0, verdict)
        assert argv[1] == "ls-files", argv
        if failure == "error":
            raise subprocess.CalledProcessError(3, argv)
        if failure == "truncated":
            # Two names, second one missing its NUL terminator.
            return subprocess.CompletedProcess(argv, 0, b"pyproject.toml\x00tests/_git_guard.py")
        if "-z" in argv:
            # Git emits UTF-8 bytes; os.fsencode follows the C locale into
            # ASCII and raises here (tier-2 R1: ASCII-locale CI). The
            # decoded paths keep os.fsencode at the assertion site.
            blob = b"".join(entry.encode("utf-8") + b"\x00" for entry in entries)
            return subprocess.CompletedProcess(argv, 0, blob)
        text = "".join(_as_git_would_print(entry) + "\n" for entry in entries)
        return subprocess.CompletedProcess(argv, 0, text)

    double = SimpleNamespace(run=fake_run, SubprocessError=subprocess.SubprocessError)
    for module in (gate, naming, self_contained):
        if hasattr(module, "subprocess"):
            monkeypatch.setattr(module, "subprocess", double)
    present = SimpleNamespace(which=lambda _cmd: "git" if git_present else None)
    monkeypatch.setattr(gate, "shutil", present)


@pytest.mark.parametrize(
    ("entries", "inside", "present", "eligible"),
    [
        pytest.param(ANCHORS, True, True, True, id="both-anchors"),
        pytest.param((), True, True, False, id="empty-inventory"),
        pytest.param(("pyproject.toml",), True, True, False, id="one-anchor"),
        pytest.param(("docs/notes.md",), True, True, False, id="foreign-tree"),
        pytest.param((), False, True, False, id="outside-work-tree"),
        pytest.param((), True, False, False, id="no-git-binary"),
    ],
)
def test_inventory_gate_requires_product_anchors(
    monkeypatch: pytest.MonkeyPatch,
    entries: tuple[str, ...],
    inside: bool,
    present: bool,
    eligible: bool,
) -> None:
    _install_git_double(monkeypatch, entries, inside_work_tree=inside, git_present=present)
    assert (gate._unavailable_reason() is None) is eligible


@pytest.mark.parametrize("failure", ["error", "truncated"])
def test_inventory_gate_rejects_broken_listings(
    monkeypatch: pytest.MonkeyPatch, failure: str
) -> None:
    _install_git_double(monkeypatch, (), failure=failure)
    assert gate._unavailable_reason() is not None


@pytest.mark.parametrize("reader", ["naming", "markdown", "prefix"])
@pytest.mark.parametrize(
    "stem",
    ["sample", "two words", "tämuden"],
    ids=["plain", "space", "unicode"],
)
def test_inventory_readers_preserve_filenames(
    monkeypatch: pytest.MonkeyPatch, reader: str, stem: str
) -> None:
    if reader == "naming":
        listed = (f"src/pkcs11_check/testcases/{stem}.py", f"tests/{stem}.py")
        _install_git_double(monkeypatch, listed)
        found = naming._tracked_test_files()
    else:
        listed = (f"docs/{stem}.md", f"tests/{stem}.md")
        _install_git_double(monkeypatch, listed)
        if reader == "markdown":
            found = self_contained._git_ls_files("*.md")
        else:
            found = self_contained._tracked_files_under("docs", "tests")
    # Compare raw bytes: an ASCII locale may surface paths via surrogates.
    got = [os.fsencode(p.relative_to(gate.REPO_ROOT).as_posix()) for p in found]
    assert got == [entry.encode("utf-8") for entry in listed]
