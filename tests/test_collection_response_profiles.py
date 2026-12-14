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
    _iter_config_flag_files,
    _iter_positional_config_files,
    _iter_target_files,
    collect_pytest_items_with_skips,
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
    # R23-4: quote the token: shlex would eat raw Windows backslashes.
    selector = shlex.join([str(other)])
    if route == "addopts":
        assert _collection_inputs_digest([str(local)], [], None, selector) is None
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
    # R23-4: quote the token: shlex would eat raw Windows backslashes.
    selector = shlex.join([str(other)])
    before = _collection_inputs_digest([str(local)], [], None, selector)
    assert before is not None
    config.write_text("[pytest]\naddopts = -k other_sample\n", encoding="utf-8")
    assert _collection_inputs_digest([str(local)], [], None, selector) != before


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
    # R23-4: quote the token: shlex would eat raw Windows backslashes.
    selector = shlex.join([str(alias)])
    if route == "addopts":
        assert _collection_inputs_digest([str(local)], [], None, selector) is None
    else:
        assert route == "args"
        assert _collection_inputs_digest([str(local)], [str(alias)], None, "") is None


def test_symlinked_positional_config_edit_rekeys_digest(tmp_path: Path) -> None:
    """An inline addopts edit in a symlinked-positional config rekeys the cache."""
    local, alias, lex = _symlink_scene(tmp_path)
    config = lex / "pytest.ini"
    config.write_text("[pytest]\naddopts = -k test_peach\n", encoding="utf-8")
    # R23-4: quote the token: shlex would eat raw Windows backslashes.
    selector = shlex.join([str(alias)])
    before = _collection_inputs_digest([str(local)], [], None, selector)
    assert before is not None
    config.write_text("[pytest]\naddopts = -k test_plum\n", encoding="utf-8")
    assert _collection_inputs_digest([str(local)], [], None, selector) != before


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


def _cache_env(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    cache = tmp_path / "cache"
    cache.mkdir(exist_ok=True)
    monkeypatch.setenv("XDG_CACHE_HOME", str(cache))
    monkeypatch.setenv("LOCALAPPDATA", str(cache))
    monkeypatch.delenv("PKCS11_CHECK_NO_COLLECTION_CACHE", raising=False)


def _dotdot_scene(tmp_path: Path) -> tuple[Path, Path, Path]:
    """Lexical ``jump/../dot/test_x.py`` token naming ``dot/test_x.py`` (R3 F2).

    ``jump`` symlinks to ``real/other/``, so the OS resolves
    ``jump/../dot/`` under ``real/`` (no such file), while pytest's
    absolutepath normpaths lexically to ``dot/`` -- which holds the
    target, its pytest.ini, and the selection profile.
    """
    dot = tmp_path / "dot"
    dot.mkdir()
    (dot / "test_x.py").write_text(
        "def test_peach():\n    raise AssertionError('collection only')\n\n"
        "def test_plum():\n    raise AssertionError('collection only')\n",
        encoding="utf-8",
    )
    other = tmp_path / "real" / "other"
    other.mkdir(parents=True)
    jump = tmp_path / "jump"
    try:
        jump.symlink_to(other, target_is_directory=True)
    except (OSError, NotImplementedError) as exc:
        pytest.skip(f"directory symlinks unavailable in this environment: {exc}")
    token = tmp_path / "jump" / ".." / "dot" / "test_x.py"
    profile = dot / "selection.txt"
    (dot / "pytest.ini").write_text(
        f"[pytest]\naddopts = {shlex.quote(f'@{profile}')}\n", encoding="utf-8"
    )
    return dot, token, profile


@_REQUIRES_ARGFILE
def test_dotdot_explicit_target_response_file_matches_fresh_plan(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """An explicit ``jump/../dot`` target must not serve a stale plan (R3 F2).

    Pytest normpaths ``..`` lexically before existence/config discovery,
    so ``dot/pytest.ini`` (addopts=@selection) governs the target.
    Editing the response file must rekey/bypass exactly like fresh.

    Exercised at the collection layer (the cache path under repair):
    the discover layer validates targets by OS path before collection,
    which is a separate, louder failure for ``..`` tokens.
    """
    dot, token, profile = _dotdot_scene(tmp_path)
    _cache_env(tmp_path, monkeypatch)
    config = (dot / "pytest.ini").resolve()
    assert config in {path.resolve() for path in _iter_target_files([str(token)])}
    assert _collection_inputs_digest([str(token)], [], None, "") is None

    def collect(fresh: bool = False) -> list[str]:
        env = dict(os.environ, PYTEST_ADDOPTS="", PYTEST_DISABLE_PLUGIN_AUTOLOAD="1")
        if fresh:
            env["PKCS11_CHECK_NO_COLLECTION_CACHE"] = "1"
        items, _skips = collect_pytest_items_with_skips([str(token)], [], env=env)
        return [item.nodeid.split("::")[-1] for item in items]

    profile.write_text("-k\ntest_peach\n", encoding="utf-8")
    initial = collect()
    assert initial == ["test_peach"]
    assert collect() == initial

    profile.write_text("-k\ntest_plum\n", encoding="utf-8")
    requested = collect(fresh=True)
    assert requested == ["test_plum"]
    assert collect() == requested


@_REQUIRES_ARGFILE
def test_dotdot_positional_response_file_matches_fresh_plan(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A ``jump/../dot`` positional token must not serve a stale plan (R3 F2).

    The positional in PYTEST_ADDOPTS selects ``dot/pytest.ini`` through
    pytest's lexical normalization, exactly like the explicit route.
    """
    dot, token, profile = _dotdot_scene(tmp_path)
    local = tmp_path / "local"
    local.mkdir()
    (local / "test_a.py").write_text(
        "def test_peach():\n    raise AssertionError('collection only')\n\n"
        "def test_plum():\n    raise AssertionError('collection only')\n",
        encoding="utf-8",
    )
    _cache_env(tmp_path, monkeypatch)
    config = (dot / "pytest.ini").resolve()
    assert config in {path.resolve() for path in _iter_positional_config_files([str(token)], [])}
    selector = shlex.join([str(token)])
    assert _collection_inputs_digest([str(local)], [], None, selector) is None

    # The positional file arg is itself collected, so the selected test
    # name appears once per file; assert the selected set, then exact
    # warm==fresh parity after the profile edit.
    profile.write_text("-k\ntest_peach\n", encoding="utf-8")
    initial = _plan(local, selector)
    assert initial[0] == ["test_a.py"]
    assert set(initial[1]) == {"test_peach"}
    assert _plan(local, selector) == initial

    profile.write_text("-k\ntest_plum\n", encoding="utf-8")
    requested = _plan(local, selector, fresh=True)
    assert set(requested[1]) == {"test_plum"}
    assert _plan(local, selector) == requested


@pytest.mark.parametrize("route", ["explicit", "positional"])
def test_dotdot_config_edit_rekeys_digest(tmp_path: Path, route: str) -> None:
    """An inline addopts edit in the ``..``-reachable config rekeys (R3 F2)."""
    dot, token, _profile = _dotdot_scene(tmp_path)
    config = dot / "pytest.ini"
    config.write_text("[pytest]\naddopts = -k test_peach\n", encoding="utf-8")
    if route == "explicit":
        before = _collection_inputs_digest([str(token)], [], None, "")
        config.write_text("[pytest]\naddopts = -k test_plum\n", encoding="utf-8")
        after = _collection_inputs_digest([str(token)], [], None, "")
    else:
        assert route == "positional"
        # R23-4: quote the token: shlex would eat raw Windows backslashes.
        selector = shlex.join([str(token)])
        before = _collection_inputs_digest([str(dot)], [], None, selector)
        config.write_text("[pytest]\naddopts = -k test_plum\n", encoding="utf-8")
        after = _collection_inputs_digest([str(dot)], [], None, selector)
    assert before is not None
    assert after is not None
    assert after != before


def _config_symlink_scene(
    tmp_path: Path, *, link_name: str, real_name: str, real_content: str
) -> tuple[Path, Path]:
    """Config dir whose two discovered filenames share one target file (R3 F2)."""
    conf = tmp_path / "confalias"
    conf.mkdir()
    (conf / "test_a.py").write_text(
        "def test_peach():\n    raise AssertionError('collection only')\n\n"
        "def test_plum():\n    raise AssertionError('collection only')\n",
        encoding="utf-8",
    )
    (conf / real_name).write_text(real_content, encoding="utf-8")
    try:
        (conf / link_name).symlink_to(conf / real_name)
    except (OSError, NotImplementedError) as exc:
        pytest.skip(f"file symlinks unavailable in this environment: {exc}")
    return conf, conf / "selection.txt"


def _two_spelling_content(*, pytest_section: str, tool_section: str) -> str:
    return f"[pytest]\naddopts = {pytest_section}\n[tool:pytest]\naddopts = {tool_section}\n"


@pytest.mark.parametrize(
    ("link_name", "real_name", "at_in_pytest"),
    [
        ("pytest.ini", "setup.cfg", True),
        ("setup.cfg", "pytest.ini", False),
    ],
    ids=["pytest-ini-link", "setup-cfg-link"],
)
def test_symlinked_config_file_both_spellings_scanned(
    tmp_path: Path, link_name: str, real_name: str, at_in_pytest: bool
) -> None:
    """Distinct config filenames sharing a target are never deduped (R3 F2).

    Pytest picks the loader by the filename spelling it finds, so the
    ``[pytest]`` section (pytest.ini spelling) and the ``[tool:pytest]``
    section (setup.cfg spelling) of one shared file are different
    profiles. Every spelling that exists is a candidate for argfile
    scanning: exactly one section carries the @response here, in
    either direction, and the digest must bypass.
    """
    conf = tmp_path / "confalias"
    profile = conf / "selection.txt"
    at_token = shlex.quote(f"@{profile}")
    content = _two_spelling_content(
        pytest_section=at_token if at_in_pytest else "-k test_peach",
        tool_section="-k test_peach" if at_in_pytest else at_token,
    )
    conf, profile = _config_symlink_scene(
        tmp_path, link_name=link_name, real_name=real_name, real_content=content
    )
    profile.write_text("-k test_peach\n", encoding="utf-8")
    expected = {"pytest.ini", "setup.cfg"}
    target_names = {p.name for p in _iter_target_files([str(conf)])} & expected
    positional_names = {p.name for p in _iter_positional_config_files([str(conf)], [])} & expected
    assert target_names == expected
    assert positional_names == expected
    assert _collection_inputs_digest([str(conf)], [], None, "") is None
    # R23-4: quote the token: shlex would eat raw Windows backslashes.
    assert _collection_inputs_digest([str(conf)], [], None, shlex.join([str(conf)])) is None


@_REQUIRES_ARGFILE
def test_symlinked_pytest_ini_config_response_file_matches_fresh_plan(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """``pytest.ini -> setup.cfg`` with @ only in ``[pytest]``: no stale plan.

    Pytest finds the pytest.ini spelling and reads ``[pytest]``; the
    shared file's ``[tool:pytest]`` section carries only an inline
    selector. Editing the response file must change the warm plan.
    """
    conf = tmp_path / "confalias"
    profile = conf / "selection.txt"
    content = _two_spelling_content(
        pytest_section=shlex.quote(f"@{profile}"),
        tool_section="-k test_peach",
    )
    conf, profile = _config_symlink_scene(
        tmp_path, link_name="pytest.ini", real_name="setup.cfg", real_content=content
    )
    _cache_env(tmp_path, monkeypatch)

    profile.write_text("-k\ntest_peach\n", encoding="utf-8")
    initial = _plan(conf, "")
    assert initial == (["test_a.py"], ["test_peach"])
    assert _plan(conf, "") == initial

    profile.write_text("-k\ntest_plum\n", encoding="utf-8")
    requested = _plan(conf, "", fresh=True)
    assert requested == (["test_a.py"], ["test_plum"])
    assert _plan(conf, "") == requested


@_REQUIRES_ARGFILE
def test_symlinked_tox_ini_config_response_file_matches_fresh_plan(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Reverse loader: ``tox.ini -> setup.cfg`` with @ only in ``[tool:pytest]``.

    Pytest skips the tox.ini spelling (no ``[pytest]`` section yields
    no config) and reads setup.cfg's ``[tool:pytest]`` addopts.
    Scanning only the tox.ini spelling would miss the response file
    and serve the previous profile warm.
    """
    conf = tmp_path / "confalias"
    profile = conf / "selection.txt"
    content = f"[tool:pytest]\naddopts = {shlex.quote(f'@{profile}')}\n"
    conf, profile = _config_symlink_scene(
        tmp_path, link_name="tox.ini", real_name="setup.cfg", real_content=content
    )
    _cache_env(tmp_path, monkeypatch)

    profile.write_text("-k\ntest_peach\n", encoding="utf-8")
    initial = _plan(conf, "")
    assert initial == (["test_a.py"], ["test_peach"])
    assert _plan(conf, "") == initial

    profile.write_text("-k\ntest_plum\n", encoding="utf-8")
    requested = _plan(conf, "", fresh=True)
    assert requested == (["test_a.py"], ["test_plum"])
    assert _plan(conf, "") == requested


def _dotdot_flag_scene(tmp_path: Path) -> tuple[Path, Path, Path, Path, Path]:
    """A ``-c jump/../outside/custom.ini`` token naming ``outside/custom.ini``.

    ``jump`` symlinks to ``real/other/``, so the OS resolves
    ``jump/../outside/`` under ``real/`` (no such file), while pytest's
    lexical normpath names ``outside/custom.ini`` -- the config whose
    addopts carry the selection profile. ``local/`` holds only the
    digest-level target, so the flag route is the only route that can
    reach the config; ``outside/`` holds the plan-level suite.
    """
    local = tmp_path / "local"
    local.mkdir()
    (local / "test_sample.py").write_text("def test_sample(): pass\n", encoding="utf-8")
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "test_a.py").write_text(
        "def test_peach():\n    raise AssertionError('collection only')\n\n"
        "def test_plum():\n    raise AssertionError('collection only')\n",
        encoding="utf-8",
    )
    other = tmp_path / "real" / "other"
    other.mkdir(parents=True)
    jump = tmp_path / "jump"
    try:
        jump.symlink_to(other, target_is_directory=True)
    except (OSError, NotImplementedError) as exc:
        pytest.skip(f"directory symlinks unavailable in this environment: {exc}")
    token = tmp_path / "jump" / ".." / "outside" / "custom.ini"
    return local, outside, outside / "custom.ini", token, outside / "selection.txt"


def _flag_digest(target: Path, token: str, route: str) -> str | None:
    if route == "addopts":
        return _collection_inputs_digest([str(target)], [], None, shlex.join(["-c", token]))
    assert route == "args"
    return _collection_inputs_digest([str(target)], ["-c", token], None, "")


@_REQUIRES_ARGFILE
@pytest.mark.parametrize("route", ["addopts", "args"])
def test_dotdot_config_flag_response_file_bypasses_digest(tmp_path: Path, route: str) -> None:
    """A @ token behind a ``..``-spelled -c config bypasses the cache (S141).

    The flag route checked the raw token only, so the lexical config
    was invisible: no bypass, and an edited profile served stale.
    """
    local, _outside, config, token, profile = _dotdot_flag_scene(tmp_path)
    profile.write_text("-k test_peach\n", encoding="utf-8")
    config.write_text(f"[pytest]\naddopts = {shlex.quote(f'@{profile}')}\n", encoding="utf-8")
    found = {path.resolve() for path in _iter_config_flag_files(["-c", str(token)])}
    assert config.resolve() in found
    assert _flag_digest(local, str(token), route) is None


@_REQUIRES_ARGFILE
def test_dotdot_config_flag_response_file_matches_fresh_plan(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Editing the profile behind a ``..``-spelled -c config replans warm.

    Pytest loads the -c file through its lexical normpath spelling, so
    the warm plan must track profile edits exactly like a fresh plan.
    """
    _local, outside, config, token, profile = _dotdot_flag_scene(tmp_path)
    _cache_env(tmp_path, monkeypatch)
    config.write_text(f"[pytest]\naddopts = {shlex.quote(f'@{profile}')}\n", encoding="utf-8")
    selector = shlex.join(["-c", str(token)])

    profile.write_text("-k\ntest_peach\n", encoding="utf-8")
    initial = _plan(outside, selector)
    assert initial == (["test_a.py"], ["test_peach"])
    assert _plan(outside, selector) == initial

    profile.write_text("-k\ntest_plum\n", encoding="utf-8")
    requested = _plan(outside, selector, fresh=True)
    assert requested == (["test_a.py"], ["test_plum"])
    assert _plan(outside, selector) == requested


@pytest.mark.parametrize("route", ["addopts", "args"])
def test_dotdot_config_flag_edit_rekeys_digest(tmp_path: Path, route: str) -> None:
    """An inline addopts edit in the ``..``-spelled -c config rekeys."""
    local, _outside, config, token, _profile = _dotdot_flag_scene(tmp_path)
    config.write_text("[pytest]\naddopts = -k test_peach\n", encoding="utf-8")
    before = _flag_digest(local, str(token), route)
    assert before is not None
    config.write_text("[pytest]\naddopts = -k test_plum\n", encoding="utf-8")
    after = _flag_digest(local, str(token), route)
    assert after is not None
    assert after != before


def test_plain_config_flag_control_unchanged(tmp_path: Path) -> None:
    """A plain -c path keeps its pre-fix behavior: keyed and rekeying."""
    local, _outside, config, _token, _profile = _dotdot_flag_scene(tmp_path)
    config.write_text("[pytest]\naddopts = -k test_peach\n", encoding="utf-8")
    found = {path.resolve() for path in _iter_config_flag_files(["-c", str(config)])}
    assert found == {config.resolve()}
    before = _flag_digest(local, str(config), "args")
    assert before is not None
    config.write_text("[pytest]\naddopts = -k test_plum\n", encoding="utf-8")
    after = _flag_digest(local, str(config), "args")
    assert after is not None
    assert after != before


@pytest.mark.parametrize(
    ("link_name", "real_name", "at_in_pytest"),
    [
        ("custom.ini", "setup.cfg", False),
        ("custom.cfg", "pytest.ini", True),
    ],
    ids=["ini-link-cfg-real", "cfg-link-ini-real"],
)
def test_config_flag_symlink_file_both_spellings_scanned(
    tmp_path: Path, link_name: str, real_name: str, at_in_pytest: bool
) -> None:
    """A symlinked -c filename is scanned under both loader spellings.

    Pytest picks the loader by filename, so the ``[pytest]`` section
    (pytest.ini spelling) and the ``[tool:pytest]`` section (setup.cfg
    spelling) of one shared file are different profiles. Scanning only
    the given spelling misses the @response in the other section.
    """
    local = tmp_path / "local"
    local.mkdir()
    (local / "test_sample.py").write_text("def test_sample(): pass\n", encoding="utf-8")
    conf = tmp_path / "confalias"
    conf.mkdir()
    profile = conf / "selection.txt"
    profile.write_text("-k test_peach\n", encoding="utf-8")
    at_token = shlex.quote(f"@{profile}")
    (conf / real_name).write_text(
        _two_spelling_content(
            pytest_section=at_token if at_in_pytest else "-k test_peach",
            tool_section="-k test_peach" if at_in_pytest else at_token,
        ),
        encoding="utf-8",
    )
    link = conf / link_name
    try:
        link.symlink_to(conf / real_name)
    except (OSError, NotImplementedError) as exc:
        pytest.skip(f"file symlinks unavailable in this environment: {exc}")
    names = {path.name for path in _iter_config_flag_files(["-c", str(link)])}
    assert {link_name, real_name} <= names
    assert _collection_inputs_digest([str(local)], ["-c", str(link)], None, "") is None


def _swapped_config_scene(tmp_path: Path) -> tuple[Path, Path, Path, Path, Path]:
    """Two real bodies plus pytest.ini/setup.cfg symlinks (R4 F2).

    Layout: swap/ holds the target module, body_peach.ini carries
    -k test_peach in both loader sections, body_plum.ini carries
    -k test_plum, and pytest.ini -> body_peach.ini,
    setup.cfg -> body_plum.ini. Pytest selects pytest.ini, so the
    cold plan is peach; swapping both link targets flips the
    selected body to plum while the resolved file set stays
    {peach, plum}.
    """
    suite = tmp_path / "swap"
    suite.mkdir()
    (suite / "test_a.py").write_text(
        "def test_peach():\n    raise AssertionError('collection only')\n\n"
        "def test_plum():\n    raise AssertionError('collection only')\n",
        encoding="utf-8",
    )
    peach = suite / "body_peach.ini"
    plum = suite / "body_plum.ini"
    peach.write_text(
        _two_spelling_content(pytest_section="-k test_peach", tool_section="-k test_peach"),
        encoding="utf-8",
    )
    plum.write_text(
        _two_spelling_content(pytest_section="-k test_plum", tool_section="-k test_plum"),
        encoding="utf-8",
    )
    link_ini = suite / "pytest.ini"
    link_cfg = suite / "setup.cfg"
    try:
        link_ini.symlink_to(peach)
        link_cfg.symlink_to(plum)
    except (OSError, NotImplementedError) as exc:
        pytest.skip(f"file symlinks unavailable in this environment: {exc}")
    return suite, link_ini, link_cfg, peach, plum


def _swap_config_links(link_ini: Path, link_cfg: Path, peach: Path, plum: Path) -> None:
    """Retarget pytest.ini -> plum and setup.cfg -> peach."""
    link_ini.unlink()
    link_cfg.unlink()
    link_ini.symlink_to(plum)
    link_cfg.symlink_to(peach)


def test_swapped_config_symlinks_explicit_matches_fresh_plan(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Swapping two config symlink targets rekeys the explicit route (R4 F2).

    Cold: pytest.ini -> peach body, setup.cfg -> plum body; pytest
    selects pytest.ini so the plan is peach. After swapping both
    targets the resolved set is unchanged but pytest selects plum;
    the digest must differ and the warm plan must equal fresh.
    """
    suite, link_ini, link_cfg, peach, plum = _swapped_config_scene(tmp_path)
    _cache_env(tmp_path, monkeypatch)

    initial = _plan(suite, "")
    assert initial == (["test_a.py"], ["test_peach"])
    assert _plan(suite, "") == initial
    before = _collection_inputs_digest([str(suite)], [], None, "")
    assert before is not None

    _swap_config_links(link_ini, link_cfg, peach, plum)
    after = _collection_inputs_digest([str(suite)], [], None, "")
    assert after is not None
    assert after != before

    requested = _plan(suite, "", fresh=True)
    assert requested == (["test_a.py"], ["test_plum"])
    assert _plan(suite, "") == requested


def test_swapped_config_symlinks_flag_matches_fresh_plan(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Swapping two -c symlink targets rekeys the flag route (R4 F2).

    Both spellings ride as -c values (last wins, pytest.ini), so the
    cold plan is peach; swapping both targets flips the winner body
    to plum while the resolved set stays {peach, plum}.
    """
    suite, link_ini, link_cfg, peach, plum = _swapped_config_scene(tmp_path)
    _cache_env(tmp_path, monkeypatch)
    selector = shlex.join(["-c", str(link_cfg), "-c", str(link_ini)])

    initial = _plan(suite, selector)
    assert initial == (["test_a.py"], ["test_peach"])
    assert _plan(suite, selector) == initial
    before = _collection_inputs_digest([str(suite)], [], None, selector)
    assert before is not None

    _swap_config_links(link_ini, link_cfg, peach, plum)
    after = _collection_inputs_digest([str(suite)], [], None, selector)
    assert after is not None
    assert after != before

    requested = _plan(suite, selector, fresh=True)
    assert requested == (["test_a.py"], ["test_plum"])
    assert _plan(suite, selector) == requested


def _legacy_collection_inputs_digest(
    targets: list[str], args: list[str], data_dir: str | None, addopts: str
) -> str | None:
    """Pre-fix digest replica: each spelling digested by resolved target only.

    Verbatim copy of _collection_inputs_digest before the R4 F2 fix
    (spelling->resolved association not keyed). Used only to prove a
    plain tree without symlinks digests byte-identically after the fix.
    """
    import hashlib
    import sys

    import pytest as _pytest

    from pkcs11_check import __version__ as pkg_version
    from pkcs11_check.core import collection as coll

    try:
        addopts_args = shlex.split(addopts) if addopts else []
    except ValueError:
        return None
    try:
        target_files = coll._iter_target_files(targets)
        flag_files = coll._iter_config_flag_files([*args, *addopts_args])
        positional_files = coll._iter_positional_config_files(args, addopts_args)
    except OSError:
        return None
    if coll._uses_pytest_argfile(args, addopts_args, target_files, flag_files, positional_files):
        return None
    try:
        capability_part = coll._capability_digest_part(
            args,
            addopts_args,
            coll._manifest_config_candidates(target_files, flag_files, positional_files),
        )
        if capability_part is None:
            return None
        parts = [
            f"fmt={coll._CACHE_FORMAT}",
            f"py={sys.hexversion}",
            f"pytest={_pytest.__version__}",
            f"pkg={pkg_version}",
            f"targets={[str(Path(t)) for t in targets]}",
            f"args={coll._digest_args(args)}",
            f"data_dir={data_dir or ''}",
            f"addopts={addopts}",
            capability_part,
        ]
        stats: list[str] = []
        for path in coll._iter_input_files(data_dir):
            stats.append(coll._input_digest_part(path))
        for path in target_files:
            stats.append(coll._input_digest_part(path.resolve()))
        for path in flag_files:
            stats.append(f"config:{coll._input_digest_part(path.resolve())}")
        for path in positional_files:
            stats.append(f"config:{coll._input_digest_part(path.resolve())}")
        stats.sort()
        parts.extend(stats)
    except OSError:
        return None
    return hashlib.sha256("\n".join(parts).encode("utf-8")).hexdigest()


def test_plain_config_digest_matches_legacy_formula(tmp_path: Path) -> None:
    """Plain real paths keep byte-identical digest contributions (R4 F2).

    Same-tree old-vs-new: no symlinks anywhere, so every spelling
    equals its resolved target and the spelling-aware fix must
    return the legacy string for each contribution. Covers target
    (suite pytest.ini), flag (custom -c), and positional (other dir)
    routes in one digest.
    """
    base = tmp_path.resolve()
    suite = base / "plain"
    suite.mkdir()
    (suite / "test_sample.py").write_text("def test_sample(): pass\n", encoding="utf-8")
    (suite / "pytest.ini").write_text("[pytest]\naddopts = -k sample\n", encoding="utf-8")
    custom = base / "custom.ini"
    custom.write_text("[pytest]\naddopts = -k sample\n", encoding="utf-8")
    other = base / "other"
    other.mkdir()
    (other / "test_other.py").write_text("def test_other(): pass\n", encoding="utf-8")
    (other / "pytest.ini").write_text("[pytest]\naddopts = -k other\n", encoding="utf-8")
    targets = [str(suite)]
    args = ["-c", str(custom), str(other)]
    new = _collection_inputs_digest(targets, args, None, "")
    legacy = _legacy_collection_inputs_digest(targets, args, None, "")
    assert new is not None
    assert legacy is not None
    assert new == legacy
