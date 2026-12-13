"""Auto-isolation collection plans must agree after editing a pytest profile (S141)."""

from __future__ import annotations

import os
import shlex
from pathlib import Path
from typing import Literal

import pytest

from pkcs11_check.core.collection import (
    CollectedPytestItem,
    _collection_inputs_digest,
    _iter_positional_config_files,
    _iter_target_files,
)
from pkcs11_check.core.file_runner import discover_auto_isolation_units

Route = Literal["env", "arg", "nested", "ini", "ancestor"]

_REQUIRES_ARGFILE = pytest.mark.skipif(
    pytest.version_tuple[:2] < (8, 2), reason="pytest added @files in 8.2"
)


def _scene(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    suite = tmp_path / "arithmetic"
    suite.mkdir()
    for filename, variant in (("test_one.py", "sample_peach"), ("test_two.py", "sample_plum")):
        (suite / filename).write_text(
            f"def test_{variant}():\n    raise AssertionError('collection only')\n",
            encoding="utf-8",
        )
    cache = tmp_path / "cache"
    cache.mkdir()
    monkeypatch.setenv("XDG_CACHE_HOME", str(cache))
    monkeypatch.setenv("LOCALAPPDATA", str(cache))
    monkeypatch.delenv("PKCS11_CHECK_NO_COLLECTION_CACHE", raising=False)
    return suite


def _plan(
    suite: Path,
    selector: str,
    *,
    pytest_args: list[str] | None = None,
    fresh: bool = False,
) -> tuple[list[str], list[str]]:
    env = dict(os.environ, PYTEST_ADDOPTS=selector, PYTEST_DISABLE_PLUGIN_AUTOLOAD="1")
    if fresh:
        env["PKCS11_CHECK_NO_COLLECTION_CACHE"] = "1"
    items: list[CollectedPytestItem] = []
    units = discover_auto_isolation_units(
        [str(suite)], suite, pytest_args=pytest_args or [], env=env, collected_out=items
    )
    return (
        [Path(u.split("::", 1)[0]).name for u in units],
        [item.nodeid.split("::")[-1] for item in items],
    )


@_REQUIRES_ARGFILE
@pytest.mark.parametrize("route", ["env", "arg", "nested", "ini", "ancestor"])
def test_edited_argument_file_matches_fresh_plan(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, route: Route
) -> None:
    """A revised response file must plan the requested file and test, warm or fresh.

    S141: the cache key carries the option and config text but not the
    referenced response-file contents, so a warm plan repeats the previous
    profile even though the count (one item) still looks right. Both the
    ordered unit file and the collected item name must match a fresh plan.
    """
    suite = _scene(tmp_path, monkeypatch)
    profile = tmp_path / "daily selection.txt"
    pytest_args: list[str] = []
    if route == "arg":
        selector = ""
        pytest_args = [f"@{profile}"]
    elif route == "nested":
        link = tmp_path / "daily.txt"
        link.write_text(f"@{profile}\n", encoding="utf-8")
        selector = shlex.quote(f"@{link}")
    elif route == "ini":
        config = tmp_path / "daily.ini"
        config.write_text(f"[pytest]\naddopts = {shlex.quote(f'@{profile}')}\n", encoding="utf-8")
        selector = shlex.join(["-c", str(config)])
    elif route == "ancestor":
        (suite / "pytest.ini").write_text(
            f"[pytest]\naddopts = {shlex.quote(f'@{profile}')}\n", encoding="utf-8"
        )
        selector = ""
    else:
        assert route == "env"
        selector = shlex.quote(f"@{profile}")

    profile.write_text("-k\nsample_peach\n", encoding="utf-8")
    initial = _plan(suite, selector, pytest_args=pytest_args)
    assert initial == (["test_one.py"], ["test_sample_peach"])
    assert _plan(suite, selector, pytest_args=pytest_args) == initial

    profile.write_text("-k\nsample_plum\n", encoding="utf-8")
    requested = _plan(suite, selector, pytest_args=pytest_args, fresh=True)
    assert requested == (["test_two.py"], ["test_sample_plum"])
    assert _plan(suite, selector, pytest_args=pytest_args) == requested


def test_inline_selector_change_matches_fresh_plan(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """An inline selector change rekeys without any response file (control)."""
    suite = _scene(tmp_path, monkeypatch)
    assert _plan(suite, "-k sample_peach") == (["test_one.py"], ["test_sample_peach"])
    assert _plan(suite, "-k sample_plum") == (["test_two.py"], ["test_sample_plum"])
    assert _plan(suite, "-k sample_plum") == _plan(suite, "-k sample_plum", fresh=True)


@_REQUIRES_ARGFILE
@pytest.mark.parametrize(
    ("pytest_args", "addopts"),
    [
        (["@profile.txt"], ""),
        ([], "@profile.txt"),
        (["-o", "addopts=@profile.txt"], ""),
        (["-oaddopts=@profile.txt"], ""),
        (["--override-ini=addopts=@profile.txt"], ""),
    ],
    ids=["arg", "env", "override-separate", "override-attached", "override-long"],
)
def test_response_file_reference_bypasses_cache_digest(
    tmp_path: Path, pytest_args: list[str], addopts: str
) -> None:
    """Any visible @ token bypasses the cache: its content is not key material."""
    target = tmp_path / "test_sample.py"
    target.write_text("def test_sample(): pass\n", encoding="utf-8")
    assert _collection_inputs_digest([str(target)], pytest_args, None, addopts) is None


@_REQUIRES_ARGFILE
@pytest.mark.parametrize("source", ["named-config", "ancestor-config"])
def test_config_sourced_response_file_bypasses_cache_digest(tmp_path: Path, source: str) -> None:
    """A @ token inside -c or discovered config addopts also bypasses."""
    suite = tmp_path / "arithmetic"
    suite.mkdir()
    target = suite / "test_sample.py"
    target.write_text("def test_sample(): pass\n", encoding="utf-8")
    profile = tmp_path / "daily selection.txt"
    profile.write_text("-k sample\n", encoding="utf-8")
    if source == "named-config":
        config = tmp_path / "daily.ini"
        config.write_text(f"[pytest]\naddopts = {shlex.quote(f'@{profile}')}\n", encoding="utf-8")
        addopts = shlex.join(["-c", str(config)])
    else:
        (suite / "pytest.ini").write_text(
            f"[pytest]\naddopts = {shlex.quote(f'@{profile}')}\n", encoding="utf-8"
        )
        addopts = ""
    assert _collection_inputs_digest([str(suite)], [], None, addopts) is None


@_REQUIRES_ARGFILE
def test_addopts_positional_config_response_file_matches_fresh_plan(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A config selected via a PYTEST_ADDOPTS positional must not serve stale (S141).

    Pytest's determine_setup derives candidate dirs from every non-option
    arg, so the positional other/ in PYTEST_ADDOPTS selects
    other/pytest.ini even though the explicit target sits in local/. Its
    addopts reference a response file: editing that file must change the
    warm plan exactly like a fresh one.
    """
    local = tmp_path / "local"
    local.mkdir()
    (local / "test_a.py").write_text(
        "def test_peach():\n    raise AssertionError('collection only')\n\n"
        "def test_plum():\n    raise AssertionError('collection only')\n",
        encoding="utf-8",
    )
    cache = tmp_path / "cache"
    cache.mkdir()
    monkeypatch.setenv("XDG_CACHE_HOME", str(cache))
    monkeypatch.setenv("LOCALAPPDATA", str(cache))
    monkeypatch.delenv("PKCS11_CHECK_NO_COLLECTION_CACHE", raising=False)
    other = tmp_path / "other"
    other.mkdir()
    profile = other / "selection.txt"
    (other / "pytest.ini").write_text(
        f"[pytest]\naddopts = {shlex.quote(f'@{profile}')}\n", encoding="utf-8"
    )
    selector = shlex.join([str(other)])

    profile.write_text("-k\ntest_peach\n", encoding="utf-8")
    initial = _plan(local, selector)
    assert initial == (["test_a.py"], ["test_peach"])
    assert _plan(local, selector) == initial

    profile.write_text("-k\ntest_plum\n", encoding="utf-8")
    requested = _plan(local, selector, fresh=True)
    assert requested == (["test_a.py"], ["test_plum"])
    assert _plan(local, selector) == requested


@_REQUIRES_ARGFILE
@pytest.mark.parametrize("route", ["addopts", "args"])
def test_positional_selected_config_response_file_bypasses_digest(
    tmp_path: Path, route: str
) -> None:
    """A @ token in a positional-selected config's addopts bypasses (S141)."""
    local = tmp_path / "local"
    local.mkdir()
    (local / "test_sample.py").write_text("def test_sample(): pass\n", encoding="utf-8")
    other = tmp_path / "other"
    other.mkdir()
    profile = tmp_path / "daily selection.txt"
    profile.write_text("-k sample\n", encoding="utf-8")
    (other / "pytest.ini").write_text(
        f"[pytest]\naddopts = {shlex.quote(f'@{profile}')}\n", encoding="utf-8"
    )
    if route == "addopts":
        assert _collection_inputs_digest([str(local)], [], None, str(other)) is None
    else:
        assert route == "args"
        assert _collection_inputs_digest([str(local)], [str(other)], None, "") is None


def test_positional_selected_config_without_response_file_keys_digest(tmp_path: Path) -> None:
    """An inline addopts edit in a positional-selected config rekeys the cache."""
    local = tmp_path / "local"
    local.mkdir()
    (local / "test_sample.py").write_text("def test_sample(): pass\n", encoding="utf-8")
    other = tmp_path / "other"
    other.mkdir()
    config = other / "pytest.ini"
    config.write_text("[pytest]\naddopts = -k sample\n", encoding="utf-8")
    before = _collection_inputs_digest([str(local)], [], None, str(other))
    assert before is not None
    config.write_text("[pytest]\naddopts = -k other_sample\n", encoding="utf-8")
    assert _collection_inputs_digest([str(local)], [], None, str(other)) != before


def _symlink_scene(tmp_path: Path) -> tuple[Path, Path, Path]:
    """Local target plus an alias symlink whose lexical parent differs.

    Layout: local/ holds the explicit target, lex/ holds the alias
    symlink and a pytest.ini, and alias -> real/other/. Pytest's
    determine_setup walks the lexical alias path, so lex/pytest.ini is
    the discovered config for a positional alias token; the resolved
    ancestors (real/other, real, tmp_path) never include lex/.
    """
    local = tmp_path / "local"
    local.mkdir()
    (local / "test_a.py").write_text(
        "def test_peach():\n    raise AssertionError('collection only')\n\n"
        "def test_plum():\n    raise AssertionError('collection only')\n",
        encoding="utf-8",
    )
    lex = tmp_path / "lex"
    lex.mkdir()
    other = tmp_path / "real" / "other"
    other.mkdir(parents=True)
    alias = lex / "alias"
    try:
        alias.symlink_to(other, target_is_directory=True)
    except (OSError, NotImplementedError) as exc:
        pytest.skip(f"directory symlinks unavailable in this environment: {exc}")
    return local, alias, lex


@_REQUIRES_ARGFILE
def test_symlinked_positional_config_response_file_matches_fresh_plan(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A config above a symlinked positional must not serve a stale plan (S141).

    The positional in PYTEST_ADDOPTS reaches lex/pytest.ini through
    the lexical alias path (alias -> real/other/), exactly as pytest's
    determine_setup walks it. Editing the response file it references
    must change the warm plan exactly like a fresh one.
    """
    local, alias, lex = _symlink_scene(tmp_path)
    cache = tmp_path / "cache"
    cache.mkdir()
    monkeypatch.setenv("XDG_CACHE_HOME", str(cache))
    monkeypatch.setenv("LOCALAPPDATA", str(cache))
    monkeypatch.delenv("PKCS11_CHECK_NO_COLLECTION_CACHE", raising=False)
    profile = lex / "selection.txt"
    (lex / "pytest.ini").write_text(
        f"[pytest]\naddopts = {shlex.quote(f'@{profile}')}\n", encoding="utf-8"
    )
    selector = shlex.join([str(alias)])

    profile.write_text("-k\ntest_peach\n", encoding="utf-8")
    initial = _plan(local, selector)
    assert initial == (["test_a.py"], ["test_peach"])
    assert _plan(local, selector) == initial

    profile.write_text("-k\ntest_plum\n", encoding="utf-8")
    requested = _plan(local, selector, fresh=True)
    assert requested == (["test_a.py"], ["test_plum"])
    assert _plan(local, selector) == requested


@_REQUIRES_ARGFILE
@pytest.mark.parametrize("route", ["addopts", "args"])
def test_symlinked_positional_config_response_file_bypasses_digest(
    tmp_path: Path, route: str
) -> None:
    """A @ token in a symlinked-positional config's addopts bypasses (S141)."""
    local, alias, lex = _symlink_scene(tmp_path)
    profile = lex / "selection.txt"
    profile.write_text("-k test_peach\n", encoding="utf-8")
    (lex / "pytest.ini").write_text(
        f"[pytest]\naddopts = {shlex.quote(f'@{profile}')}\n", encoding="utf-8"
    )
    config = (lex / "pytest.ini").resolve()
    found = {path.resolve() for path in _iter_positional_config_files([str(alias)], [])}
    assert config in found
    if route == "addopts":
        assert _collection_inputs_digest([str(local)], [], None, str(alias)) is None
    else:
        assert route == "args"
        assert _collection_inputs_digest([str(local)], [str(alias)], None, "") is None


def test_symlinked_positional_config_edit_rekeys_digest(tmp_path: Path) -> None:
    """An inline addopts edit in a symlinked-positional config rekeys the cache."""
    local, alias, lex = _symlink_scene(tmp_path)
    config = lex / "pytest.ini"
    config.write_text("[pytest]\naddopts = -k test_peach\n", encoding="utf-8")
    before = _collection_inputs_digest([str(local)], [], None, str(alias))
    assert before is not None
    config.write_text("[pytest]\naddopts = -k test_plum\n", encoding="utf-8")
    assert _collection_inputs_digest([str(local)], [], None, str(alias)) != before


def _explicit_symlink_scene(tmp_path: Path) -> tuple[Path, Path]:
    """Explicit target reached through a directory-symlink junction.

    Layout: lex/ holds the alias symlink and a pytest.ini, and
    alias -> real/other/ which holds the target test module. Pytest
    discovers lex/pytest.ini through the lexical alias path; the
    resolved ancestors (real/other, real, tmp_path) never include lex/.
    """
    lex = tmp_path / "lex"
    lex.mkdir()
    other = tmp_path / "real" / "other"
    other.mkdir(parents=True)
    (other / "test_a.py").write_text(
        "def test_peach():\n    raise AssertionError('collection only')\n\n"
        "def test_plum():\n    raise AssertionError('collection only')\n",
        encoding="utf-8",
    )
    alias = lex / "alias"
    try:
        alias.symlink_to(other, target_is_directory=True)
    except (OSError, NotImplementedError) as exc:
        pytest.skip(f"directory symlinks unavailable in this environment: {exc}")
    return alias, lex


def _explicit_target(alias: Path, form: str) -> str:
    if form == "dir":
        return str(alias)
    if form == "file":
        return str(alias / "test_a.py")
    assert form == "nodeid"
    return f"{alias / 'test_a.py'}::test_peach"


@_REQUIRES_ARGFILE
def test_explicit_symlinked_target_response_file_matches_fresh_plan(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A config above a symlinked explicit target must not serve stale (S141).

    The explicit target is the alias dir itself (alias -> real/other/),
    so pytest discovers lex/pytest.ini through the lexical path. Editing
    the response file it references must change the warm plan exactly
    like a fresh one.
    """
    alias, lex = _explicit_symlink_scene(tmp_path)
    cache = tmp_path / "cache"
    cache.mkdir()
    monkeypatch.setenv("XDG_CACHE_HOME", str(cache))
    monkeypatch.setenv("LOCALAPPDATA", str(cache))
    monkeypatch.delenv("PKCS11_CHECK_NO_COLLECTION_CACHE", raising=False)
    profile = lex / "selection.txt"
    (lex / "pytest.ini").write_text(
        f"[pytest]\naddopts = {shlex.quote(f'@{profile}')}\n", encoding="utf-8"
    )

    profile.write_text("-k\ntest_peach\n", encoding="utf-8")
    initial = _plan(alias, "")
    assert initial == (["test_a.py"], ["test_peach"])
    assert _plan(alias, "") == initial

    profile.write_text("-k\ntest_plum\n", encoding="utf-8")
    requested = _plan(alias, "", fresh=True)
    assert requested == (["test_a.py"], ["test_plum"])
    assert _plan(alias, "") == requested


@_REQUIRES_ARGFILE
@pytest.mark.parametrize("form", ["dir", "file", "nodeid"])
def test_explicit_symlinked_target_config_response_file_bypasses_digest(
    tmp_path: Path, form: str
) -> None:
    """A @ token in a symlinked-target config's addopts bypasses (S141)."""
    alias, lex = _explicit_symlink_scene(tmp_path)
    profile = lex / "selection.txt"
    profile.write_text("-k test_peach\n", encoding="utf-8")
    (lex / "pytest.ini").write_text(
        f"[pytest]\naddopts = {shlex.quote(f'@{profile}')}\n", encoding="utf-8"
    )
    target = _explicit_target(alias, form)
    config = (lex / "pytest.ini").resolve()
    found = {path.resolve() for path in _iter_target_files([target])}
    assert config in found
    assert _collection_inputs_digest([target], [], None, "") is None


@pytest.mark.parametrize("form", ["dir", "file", "nodeid"])
def test_explicit_symlinked_target_config_edit_rekeys_digest(tmp_path: Path, form: str) -> None:
    """An inline addopts edit in a symlinked-target config rekeys the cache."""
    alias, lex = _explicit_symlink_scene(tmp_path)
    config = lex / "pytest.ini"
    config.write_text("[pytest]\naddopts = -k test_peach\n", encoding="utf-8")
    target = _explicit_target(alias, form)
    before = _collection_inputs_digest([target], [], None, "")
    assert before is not None
    config.write_text("[pytest]\naddopts = -k test_plum\n", encoding="utf-8")
    assert _collection_inputs_digest([target], [], None, "") != before


def test_ordinary_at_signs_keep_cache_digest(tmp_path: Path) -> None:
    """Non-leading @ signs (emails, -k values) must not defeat the cache."""
    suite = tmp_path / "arithmetic"
    suite.mkdir()
    target = suite / "test_sample.py"
    target.write_text("def test_sample(): pass\n", encoding="utf-8")
    (tmp_path / "pyproject.toml").write_text(
        '[project]\nauthors = ["Sample <sample@example.test>"]\n', encoding="utf-8"
    )
    assert _collection_inputs_digest([str(suite)], [], None, "") is not None
    assert (
        _collection_inputs_digest([str(suite)], ["-k", "test_user@example"], None, "") is not None
    )
