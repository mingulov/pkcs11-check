"""Tests for pytest collection metadata helpers."""

from __future__ import annotations

import json
import os
import shlex
import subprocess
from collections.abc import Callable
from pathlib import Path
from types import SimpleNamespace

import pytest

from pkcs11_check.core import collection as col
from pkcs11_check.core.collection import (
    CollectedPytestItem,
    CollectedSkip,
    _read_collection_cache,
    collect_pytest_item_metadata,
    collect_pytest_items_with_skips,
    load_collection_manifest,
    load_collection_manifest_with_skips,
    save_collection_manifest,
)


def test_collection_manifest_round_trip(tmp_path: Path) -> None:
    manifest_path = tmp_path / "collection.json"
    items = [
        CollectedPytestItem(
            nodeid="tests/test_demo.py::test_case",
            file_path=str((tmp_path / "test_demo.py").resolve()),
            markers=["subprocess_per_test", "smoke"],
        )
    ]

    save_collection_manifest(manifest_path, items)

    assert load_collection_manifest(manifest_path) == items


def test_collect_pytest_item_metadata_reports_markers(tmp_path: Path) -> None:
    target = tmp_path / "test_demo.py"
    target.write_text(
        "import pytest\n"
        "pytestmark = [pytest.mark.subprocess_per_test, pytest.mark.smoke]\n\n"
        "def test_case():\n"
        "    assert True\n",
        encoding="utf-8",
    )

    items = collect_pytest_item_metadata([str(target)], [])

    # Assert the node-id IDENTIFIES this file and test, not its exact relative spelling.
    # The spelling depends on pytest's rootdir, which is the common ancestor of the CWD and
    # the args -- so it is "test_demo.py::test_case" here but an absolute path when the file
    # is on a different drive from the CWD (Windows CI: workspace D:, %TEMP% C:), where
    # pytest emits no path at all and item_nodeid substitutes the absolute one. File
    # identity is the contract; the relative form was an accident of where pytest was run.
    assert len(items) == 1
    assert items[0].nodeid.endswith(f"{target.name}::test_case")
    assert items[0].file_path == str(target.resolve())
    assert set(items[0].markers) >= {"subprocess_per_test", "smoke"}


# ---------------------------------------------------------------------------
# F-016: malformed manifest entries fail loudly, never skip silently
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "items",
    [
        [{"nodeid": 123, "file_path": "x.py"}],
        [{"nodeid": "n"}],
        [{"file_path": "x.py"}],
        ["not-an-object"],
        [None],
        [{"nodeid": "n", "file_path": "f", "markers": "slow"}],
        [{"nodeid": "n", "file_path": "f", "markers": ["ok", 7]}],
        [{"nodeid": "n", "file_path": "f", "markers": None}],
    ],
)
def test_load_collection_manifest_rejects_malformed_entries(
    tmp_path: Path, items: list[object]
) -> None:
    """F-016: every silent-skip shape is now a loud ValueError."""
    manifest_path = tmp_path / "collection.json"
    manifest_path.write_text(json.dumps({"items": items}), encoding="utf-8")
    with pytest.raises(ValueError, match="invalid collection manifest"):
        load_collection_manifest(manifest_path)


def test_load_collection_manifest_keeps_tolerant_shapes(tmp_path: Path) -> None:
    """Strictness rejects malformed entries, not forward-compatible shapes."""
    manifest_path = tmp_path / "collection.json"
    manifest_path.write_text(
        json.dumps(
            {
                "items": [
                    {
                        "nodeid": "a.py::t",
                        "file_path": "a.py",
                        "future_key": {"nested": [1]},
                    }
                ]
            }
        ),
        encoding="utf-8",
    )
    (item,) = load_collection_manifest(manifest_path)
    assert (item.nodeid, item.file_path, item.markers) == ("a.py::t", "a.py", [])

    bare_path = tmp_path / "bare.json"
    bare_path.write_text(json.dumps([{"nodeid": "b.py::t", "file_path": "b.py"}]), encoding="utf-8")
    (bare,) = load_collection_manifest(bare_path)
    assert (bare.nodeid, bare.file_path) == ("b.py::t", "b.py")


def test_malformed_cache_invalidates(tmp_path: Path) -> None:
    """F-016: a cache with a malformed entry reads as a miss (recollect)."""
    cache_path = tmp_path / "digest.json"
    cache_path.write_text(
        json.dumps(
            {
                "items": [
                    {"nodeid": "a.py::t", "file_path": "a.py", "markers": []},
                    {"bogus": "entry"},
                ]
            }
        ),
        encoding="utf-8",
    )
    assert _read_collection_cache(cache_path) is None


def test_malformed_cache_triggers_fresh_collection(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """F-016 composition: corrupt cache is skipped, fresh output wins and replaces it."""
    cache_dir = tmp_path / "cache"
    cache_dir.mkdir()
    monkeypatch.setattr(col, "_collection_cache_dir", lambda: cache_dir)
    targets, args = ["t.py"], ["-p", "no:cacheprovider"]
    digest = col._collection_inputs_digest(targets, args, None)
    assert digest is not None
    cache_path = cache_dir / f"{digest}.json"
    cache_path.write_text(json.dumps({"items": [{"bogus": "entry"}]}), encoding="utf-8")

    calls: list[list[str]] = []

    def _fake_run(cmd: list[str], **kwargs: object) -> subprocess.CompletedProcess[str]:
        del kwargs
        calls.append(cmd)
        out = Path(cmd[cmd.index("--output") + 1])
        out.write_text(
            json.dumps({"items": [{"nodeid": "t.py::t", "file_path": "t.py", "markers": []}]}),
            encoding="utf-8",
        )
        return subprocess.CompletedProcess(cmd, 0, "", "")

    monkeypatch.setattr(col.subprocess, "run", _fake_run)
    items = collect_pytest_item_metadata(targets, args, env={})

    assert len(calls) == 1
    assert [item.nodeid for item in items] == ["t.py::t"]
    assert len(json.loads(cache_path.read_text(encoding="utf-8"))["items"]) == 1


def test_malformed_fresh_collection_fails_visibly(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """F-016: malformed helper output raises out of collection (exit-2 path)."""

    def _fake_run(cmd: list[str], **kwargs: object) -> subprocess.CompletedProcess[str]:
        del kwargs
        out = Path(cmd[cmd.index("--output") + 1])
        out.write_text(json.dumps({"items": [{"nodeid": 123}]}), encoding="utf-8")
        return subprocess.CompletedProcess(cmd, 0, "", "")

    monkeypatch.setattr(col.subprocess, "run", _fake_run)
    with pytest.raises(ValueError, match="invalid collection manifest"):
        collect_pytest_item_metadata(
            ["anything.py"], [], env={"PKCS11_CHECK_NO_COLLECTION_CACHE": "1"}
        )


def test_explicit_empty_env_is_not_treated_as_unset(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """An explicitly-passed empty env means empty, not 'inherit os.environ'."""
    monkeypatch.setenv("PKCS11_CHECK_NO_COLLECTION_CACHE", "1")
    monkeypatch.setenv("PKCS11_CHECK_DATA_DIR", "/should/not/leak")
    seen: dict[str, object] = {}

    def _fake_run(cmd: list[str], **kwargs: object) -> subprocess.CompletedProcess[str]:
        seen["env"] = kwargs.get("env")
        out = Path(cmd[cmd.index("--output") + 1])
        out.write_text(json.dumps({"items": []}), encoding="utf-8")
        return subprocess.CompletedProcess(cmd, 0, "", "")

    monkeypatch.setattr(col.subprocess, "run", _fake_run)
    monkeypatch.setattr(col, "_collection_cache_dir", lambda: tmp_path)
    collect_pytest_item_metadata(["anything.py"], [], env={})
    assert seen["env"] == {}, f"explicit empty env leaked os.environ: {seen['env']!r}"


def _fake_collect_run(
    seen: dict[str, object],
) -> Callable[..., subprocess.CompletedProcess[str]]:
    def _fake_run(cmd: list[str], **kwargs: object) -> subprocess.CompletedProcess[str]:
        seen["ran"] = True
        out = Path(cmd[cmd.index("--output") + 1])
        out.write_text(json.dumps({"items": []}), encoding="utf-8")
        return subprocess.CompletedProcess(cmd, 0, "", "")

    return _fake_run


def test_explicit_env_dropping_data_override_bypasses_cache(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """Parent override + env without it: digest would hash A while child reads B (F2).

    The cache must be bypassed rather than serve a manifest collected elsewhere.
    """
    data_a = tmp_path / "data-a"
    data_a.mkdir()
    monkeypatch.setenv("PKCS11_CHECK_DATA_DIR", str(data_a))
    monkeypatch.delenv("PKCS11_CHECK_NO_COLLECTION_CACHE", raising=False)
    seen: dict[str, object] = {}
    consulted: list[Path] = []

    def _spy_read_cache(path: Path) -> None:
        consulted.append(path)
        return None

    monkeypatch.setattr("pkcs11_check.core.collection.subprocess.run", _fake_collect_run(seen))
    monkeypatch.setattr(col, "_collection_cache_dir", lambda: tmp_path)
    monkeypatch.setattr(col, "_read_collection_cache", _spy_read_cache)
    collect_pytest_item_metadata(["anything.py"], [], env={})
    assert seen.get("ran") is True, "child collection did not run"
    assert consulted == [], f"stale cache consulted despite dropped override: {consulted!r}"


def test_explicit_env_with_differing_home_bypasses_cache(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """Explicit HOME != parent HOME changes the fallback root: bypass (R2b).

    Path.home() honors $HOME, so the parent digest and the child would walk
    different XDG fallback trees.
    """
    home_a = tmp_path / "home-a"
    home_b = tmp_path / "home-b"
    home_a.mkdir()
    home_b.mkdir()
    monkeypatch.setenv("HOME", str(home_a))
    monkeypatch.delenv("PKCS11_CHECK_DATA_DIR", raising=False)
    monkeypatch.delenv("PKCS11_CHECK_NO_COLLECTION_CACHE", raising=False)
    seen: dict[str, object] = {}
    consulted: list[Path] = []

    def _spy_read_cache(path: Path) -> None:
        consulted.append(path)
        return None

    monkeypatch.setattr("pkcs11_check.core.collection.subprocess.run", _fake_collect_run(seen))
    monkeypatch.setattr(col, "_collection_cache_dir", lambda: tmp_path)
    monkeypatch.setattr(col, "_read_collection_cache", _spy_read_cache)
    collect_pytest_item_metadata(["anything.py"], [], env={"HOME": str(home_b)})
    assert seen.get("ran") is True, "child collection did not run"
    assert consulted == [], f"stale cache consulted despite shifted HOME: {consulted!r}"


def test_explicit_env_dropping_home_bypasses_cache(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """Explicit env without HOME while the parent has it: bypass (R2b).

    Pwd-fallback equivalence is platform fragile; bypass is always correct.
    """
    home_a = tmp_path / "home-a"
    home_a.mkdir()
    monkeypatch.setenv("HOME", str(home_a))
    monkeypatch.delenv("PKCS11_CHECK_DATA_DIR", raising=False)
    monkeypatch.delenv("PKCS11_CHECK_NO_COLLECTION_CACHE", raising=False)
    seen: dict[str, object] = {}
    consulted: list[Path] = []

    def _spy_read_cache(path: Path) -> None:
        consulted.append(path)
        return None

    monkeypatch.setattr("pkcs11_check.core.collection.subprocess.run", _fake_collect_run(seen))
    monkeypatch.setattr(col, "_collection_cache_dir", lambda: tmp_path)
    monkeypatch.setattr(col, "_read_collection_cache", _spy_read_cache)
    collect_pytest_item_metadata(["anything.py"], [], env={})
    assert seen.get("ran") is True, "child collection did not run"
    assert consulted == [], f"stale cache consulted despite dropped HOME: {consulted!r}"


def test_explicit_env_with_same_home_uses_cache(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """Control: carried HOME keeps the cache (R2b)."""
    home_a = tmp_path / "home-a"
    home_a.mkdir()
    monkeypatch.setenv("HOME", str(home_a))
    monkeypatch.delenv("PKCS11_CHECK_DATA_DIR", raising=False)
    monkeypatch.delenv("PKCS11_CHECK_NO_COLLECTION_CACHE", raising=False)
    seen: dict[str, object] = {}
    consulted: list[Path] = []

    def _spy_read_cache(path: Path) -> None:
        consulted.append(path)
        return None

    monkeypatch.setattr("pkcs11_check.core.collection.subprocess.run", _fake_collect_run(seen))
    monkeypatch.setattr(col, "_collection_cache_dir", lambda: tmp_path)
    monkeypatch.setattr(col, "_read_collection_cache", _spy_read_cache)
    carried: dict[str, str] = {"HOME": str(home_a)}
    for var in ("USERPROFILE", "HOMEDRIVE", "HOMEPATH"):
        # Portable control: every home-root input the parent has set must be
        # carried, or the bypass under test fires for the wrong variable.
        if os.environ.get(var) is not None:
            carried[var] = os.environ[var]
    collect_pytest_item_metadata(["anything.py"], [], env=carried)
    assert len(consulted) == 1, "cache not consulted despite identical HOME"


def test_explicit_env_with_differing_userprofile_bypasses_cache(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """Windows root input: differing USERPROFILE also bypasses (R2b)."""
    home_dir = tmp_path / "home"
    home_dir.mkdir()
    monkeypatch.setenv("HOME", str(home_dir))
    monkeypatch.setenv("USERPROFILE", "C:\\Users\\a")
    monkeypatch.delenv("PKCS11_CHECK_DATA_DIR", raising=False)
    monkeypatch.delenv("PKCS11_CHECK_NO_COLLECTION_CACHE", raising=False)
    seen: dict[str, object] = {}
    consulted: list[Path] = []

    def _spy_read_cache(path: Path) -> None:
        consulted.append(path)
        return None

    monkeypatch.setattr("pkcs11_check.core.collection.subprocess.run", _fake_collect_run(seen))
    monkeypatch.setattr(col, "_collection_cache_dir", lambda: tmp_path)
    monkeypatch.setattr(col, "_read_collection_cache", _spy_read_cache)
    collect_pytest_item_metadata(
        ["anything.py"],
        [],
        env={"USERPROFILE": "C:\\Users\\b", "HOME": str(home_dir)},
    )
    assert seen.get("ran") is True, "child collection did not run"
    assert consulted == [], f"stale cache consulted despite shifted USERPROFILE: {consulted!r}"


@pytest.mark.parametrize("var", ["HOMEDRIVE", "HOMEPATH"])
def test_explicit_env_with_differing_drive_path_bypasses_cache(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, var: str
) -> None:
    """Windows fallback without USERPROFILE: differing drive/path bypasses (R3b).

    USERPROFILE is absent on both sides to isolate the HOMEDRIVE/HOMEPATH
    fallback that Path.home() uses in that case.
    """
    home_dir = tmp_path / "home"
    home_dir.mkdir()
    old = "C:" if var == "HOMEDRIVE" else "\\Users\\a"
    new = "D:" if var == "HOMEDRIVE" else "\\Users\\b"
    monkeypatch.setenv("HOME", str(home_dir))
    monkeypatch.setenv(var, old)
    monkeypatch.delenv("USERPROFILE", raising=False)
    monkeypatch.delenv("PKCS11_CHECK_DATA_DIR", raising=False)
    monkeypatch.delenv("PKCS11_CHECK_NO_COLLECTION_CACHE", raising=False)
    seen: dict[str, object] = {}
    consulted: list[Path] = []

    def _spy_read_cache(path: Path) -> None:
        consulted.append(path)
        return None

    monkeypatch.setattr("pkcs11_check.core.collection.subprocess.run", _fake_collect_run(seen))
    monkeypatch.setattr(col, "_collection_cache_dir", lambda: tmp_path)
    monkeypatch.setattr(col, "_read_collection_cache", _spy_read_cache)
    collect_pytest_item_metadata(["anything.py"], [], env={"HOME": str(home_dir), var: new})
    assert seen.get("ran") is True, "child collection did not run"
    assert consulted == [], f"stale cache consulted despite shifted {var}: {consulted!r}"


def test_explicit_env_carrying_drive_path_uses_cache(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """Control: identical drive/path keeps the cache (R3b)."""
    home_dir = tmp_path / "home"
    home_dir.mkdir()
    monkeypatch.setenv("HOME", str(home_dir))
    monkeypatch.setenv("HOMEDRIVE", "C:")
    monkeypatch.setenv("HOMEPATH", "\\Users\\a")
    monkeypatch.delenv("USERPROFILE", raising=False)
    monkeypatch.delenv("PKCS11_CHECK_DATA_DIR", raising=False)
    monkeypatch.delenv("PKCS11_CHECK_NO_COLLECTION_CACHE", raising=False)
    seen: dict[str, object] = {}
    consulted: list[Path] = []

    def _spy_read_cache(path: Path) -> None:
        consulted.append(path)
        return None

    monkeypatch.setattr("pkcs11_check.core.collection.subprocess.run", _fake_collect_run(seen))
    monkeypatch.setattr(col, "_collection_cache_dir", lambda: tmp_path)
    monkeypatch.setattr(col, "_read_collection_cache", _spy_read_cache)
    collect_pytest_item_metadata(
        ["anything.py"],
        [],
        env={"HOME": str(home_dir), "HOMEDRIVE": "C:", "HOMEPATH": "\\Users\\a"},
    )
    assert len(consulted) == 1, "cache not consulted despite identical drive/path"


def test_explicit_env_carrying_data_override_uses_cache(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """Control: env carrying the same override keeps the cache (no wholesale disable)."""
    data_a = tmp_path / "data-a"
    data_a.mkdir()
    monkeypatch.setenv("PKCS11_CHECK_DATA_DIR", str(data_a))
    monkeypatch.delenv("PKCS11_CHECK_NO_COLLECTION_CACHE", raising=False)
    seen: dict[str, object] = {}
    consulted: list[Path] = []

    def _spy_read_cache(path: Path) -> None:
        consulted.append(path)
        return None

    monkeypatch.setattr("pkcs11_check.core.collection.subprocess.run", _fake_collect_run(seen))
    monkeypatch.setattr(col, "_collection_cache_dir", lambda: tmp_path)
    monkeypatch.setattr(col, "_read_collection_cache", _spy_read_cache)
    collect_pytest_item_metadata(["anything.py"], [], env={"PKCS11_CHECK_DATA_DIR": str(data_a)})
    assert len(consulted) == 1, "cache not consulted despite carried override"


def test_collect_items_with_skips_reports_module_skip(tmp_path: Path) -> None:
    """R18-2a: a module-level skip yields no items and one skip record."""
    target = tmp_path / "test_skipped_mod.py"
    target.write_text(
        "import pytest\n"
        'pytest.skip("vectors not cloned", allow_module_level=True)\n'
        "\n"
        "def test_never():\n"
        "    pass\n",
        encoding="utf-8",
    )
    env = {**os.environ, "PKCS11_CHECK_NO_COLLECTION_CACHE": "1"}
    items, skips = collect_pytest_items_with_skips([str(target)], [], env=env)
    assert items == []
    assert len(skips) == 1
    assert skips[0].nodeid.endswith(target.name)
    assert skips[0].reason == "vectors not cloned"


def _finish(plugin: col._CollectionPlugin, items: list[object]) -> None:
    """Drive collection finish with fake items (deferred skip resolution)."""
    plugin.pytest_collection_finish(SimpleNamespace(items=items))


def _fake_item(nodeid: str, path: Path) -> object:
    parent = type("Parent", (), {"iter_markers": staticmethod(list)})
    return SimpleNamespace(nodeid=nodeid, path=path, parent=parent, own_markers=[])


def test_collection_skip_empty_nodeid_resolves_from_longrepr(tmp_path: Path) -> None:
    """R21-3: an empty nodeid (cross-rootpath target) resolves to the file
    named by the skip longrepr -- the shape Windows CI produces."""
    from types import SimpleNamespace

    target = tmp_path / "test_skipped_mod.py"
    target.write_text("def test_never(): pass\n", encoding="utf-8")
    plugin = col._CollectionPlugin()
    plugin.pytest_collectreport(
        SimpleNamespace(
            outcome="skipped",
            nodeid="",
            longrepr=(str(target), 2, "Skipped: vectors not cloned"),
        )
    )
    assert plugin.skips == []
    _finish(plugin, [])
    assert plugin.skips == [col.CollectedSkip(nodeid=str(target), reason="vectors not cloned")]


def test_collection_skip_empty_nodeid_keeps_empty_without_path() -> None:
    """R21-3: a string longrepr carries no file, so the nodeid stays empty
    rather than misattributing (session skips included)."""
    from types import SimpleNamespace

    plugin = col._CollectionPlugin()
    plugin.pytest_collectreport(
        SimpleNamespace(outcome="skipped", nodeid="", longrepr="Skipped: no dice")
    )
    _finish(plugin, [])
    assert plugin.skips == [col.CollectedSkip(nodeid="", reason="no dice")]


def test_collection_skip_empty_nodeid_rejects_missing_longrepr_path() -> None:
    """R21-3: a longrepr path that is not a file is not trusted either."""
    from types import SimpleNamespace

    plugin = col._CollectionPlugin()
    plugin.pytest_collectreport(
        SimpleNamespace(
            outcome="skipped",
            nodeid="",
            longrepr=("/nonexistent/test_gone.py", 1, "Skipped: why"),
        )
    )
    _finish(plugin, [])
    assert plugin.skips == [col.CollectedSkip(nodeid="", reason="why")]


def test_collection_skip_nonempty_nodeid_ignores_longrepr(tmp_path: Path) -> None:
    """R21-3: pytest's own nodeid always wins over the longrepr fallback."""
    from types import SimpleNamespace

    other = tmp_path / "test_other.py"
    other.write_text("def test_never(): pass\n", encoding="utf-8")
    plugin = col._CollectionPlugin()
    plugin.pytest_collectreport(
        SimpleNamespace(
            outcome="skipped",
            nodeid="test_skipped_mod.py",
            longrepr=(str(other), 2, "Skipped: vectors not cloned"),
        )
    )
    assert plugin.skips == [
        col.CollectedSkip(nodeid="test_skipped_mod.py", reason="vectors not cloned")
    ]


def test_collection_skip_same_helper_skips_stay_distinct(tmp_path: Path) -> None:
    """R22-3: two files skipping from one shared helper keep both records."""
    from types import SimpleNamespace

    first = tmp_path / "test_xts.py"
    second = tmp_path / "test_ccm.py"
    helper = tmp_path / "acvp_loader.py"
    for path in (first, second, helper):
        path.write_text("# stub\n", encoding="utf-8")
    plugin = col._CollectionPlugin()
    for target in (first, second):
        plugin.pytest_collectstart(SimpleNamespace(nodeid="", path=target))
        plugin.pytest_collectreport(
            SimpleNamespace(
                outcome="skipped",
                nodeid="",
                longrepr=(str(helper), 27, "Skipped: vectors unavailable"),
            )
        )
    assert plugin.skips == []
    _finish(plugin, [])
    assert plugin.skips == [
        col.CollectedSkip(nodeid=str(first), reason="vectors unavailable"),
        col.CollectedSkip(nodeid=str(second), reason="vectors unavailable"),
    ]


def test_collection_skip_completed_file_never_pairs(tmp_path: Path) -> None:
    """R23-1: a file with final items cannot absorb an empty skip, however
    late its items arrive (the pruned-passed case stays honest)."""
    from types import SimpleNamespace

    mod = tmp_path / "test_mod.py"
    mod.write_text("def test_case(): pass\n", encoding="utf-8")
    plugin = col._CollectionPlugin()
    plugin.pytest_collectstart(SimpleNamespace(nodeid="", path=tmp_path))
    plugin.pytest_collectstart(SimpleNamespace(nodeid="", path=mod))
    plugin.pytest_collectreport(
        SimpleNamespace(
            outcome="skipped",
            nodeid="",
            longrepr=(str(mod), 3, "Skipped: no dice"),
        )
    )
    _finish(plugin, [_fake_item(f"{mod}::test_case", mod)])
    assert plugin.skips == [col.CollectedSkip(nodeid="", reason="no dice")]


def test_collection_skip_deselected_file_never_pairs(tmp_path: Path) -> None:
    """R23-1: -k-emptied files count as completed via deselection events."""
    from types import SimpleNamespace

    mod = tmp_path / "test_mod.py"
    mod.write_text("def test_case(): pass\n", encoding="utf-8")
    plugin = col._CollectionPlugin()
    plugin.pytest_collectstart(SimpleNamespace(nodeid="", path=mod))
    plugin.pytest_deselected([SimpleNamespace(path=mod)])
    plugin.pytest_collectreport(
        SimpleNamespace(
            outcome="skipped",
            nodeid="",
            longrepr=(str(mod), 3, "Skipped: no dice"),
        )
    )
    _finish(plugin, [])
    assert plugin.skips == [col.CollectedSkip(nodeid="", reason="no dice")]


def test_collection_skip_string_longrepr_never_pairs(tmp_path: Path) -> None:
    """R28-1: a string longrepr (session-shaped) never absorbs a file
    start, however eligible -- pairing needs a module-shaped tuple."""
    from types import SimpleNamespace

    mod = tmp_path / "test_mod.py"
    mod.write_text("def test_case(): pass\n", encoding="utf-8")
    plugin = col._CollectionPlugin()
    plugin.pytest_collectstart(SimpleNamespace(nodeid="", path=mod))
    plugin.pytest_collectreport(
        SimpleNamespace(outcome="skipped", nodeid="", longrepr="Skipped: no dice")
    )
    _finish(plugin, [])
    assert plugin.skips == [col.CollectedSkip(nodeid="", reason="no dice")]


def test_collection_skip_conftest_tuple_names_conftest_not_module(
    tmp_path: Path,
) -> None:
    """R29-1: a tuple longrepr from a conftest hook is a session skip: it
    must not pair with an eligible module start, and resolves to the
    raising conftest instead."""
    from types import SimpleNamespace

    mod = tmp_path / "test_mod.py"
    mod.write_text("def test_case(): pass\n", encoding="utf-8")
    conftest = tmp_path / "conftest.py"
    conftest.write_text("# hook\n", encoding="utf-8")
    plugin = col._CollectionPlugin()
    plugin.pytest_collectstart(SimpleNamespace(nodeid="", path=mod))
    plugin.pytest_collectreport(
        SimpleNamespace(
            outcome="skipped",
            nodeid="",
            longrepr=(str(conftest), 7, "Skipped: hook says no"),
        )
    )
    _finish(plugin, [])
    assert plugin.skips == [col.CollectedSkip(nodeid=str(conftest), reason="hook says no")]


def _fake_result(value: object | None) -> object:
    from types import SimpleNamespace

    return SimpleNamespace(get_result=lambda: value)


def test_make_monitoring_marks_final_report(tmp_path: Path) -> None:
    """R27-1: the monitor stamps whatever make returns (incl. replacements)
    and ignores other hooks and empty outcomes."""
    from types import SimpleNamespace

    target = tmp_path / "test_skipped_mod.py"
    target.write_text("def test_never(): pass\n", encoding="utf-8")
    report: object = SimpleNamespace(outcome="skipped", nodeid="")
    assert (
        col._stamp_make_collect_report(
            _fake_result(report),
            "pytest_make_collect_report",
            [],
            {"collector": SimpleNamespace(path=target)},
        )
        is None
    )
    assert report._p11c_nodeid == (str(target), False)
    other: object = SimpleNamespace(outcome="skipped", nodeid="")
    col._stamp_make_collect_report(
        _fake_result(other),
        "pytest_collection",
        [],
        {"collector": SimpleNamespace(path=target)},
    )
    assert not hasattr(other, "_p11c_nodeid")
    col._stamp_make_collect_report(
        _fake_result(None),
        "pytest_make_collect_report",
        [],
        {"collector": SimpleNamespace(path=target)},
    )


def _drive_make_wrapper(plugin: col._CollectionPlugin, collector: object, report: object) -> object:
    """Drive the make_collect_report wrapper hook manually (pluggy protocol)."""
    gen = plugin.pytest_make_collect_report(collector)  # type: ignore[arg-type]
    next(gen)
    try:
        gen.send(report)
    except StopIteration as stop:
        return stop.value
    raise AssertionError("wrapper hook must return via StopIteration")


def test_make_wrapper_marks_with_kind(tmp_path: Path) -> None:
    """R30-1: the restored wrapper stamps (path, is-session) tuples."""
    from types import SimpleNamespace
    from unittest.mock import MagicMock

    import pytest as _pytest

    target = tmp_path / "test_skipped_mod.py"
    target.write_text("def test_never(): pass\n", encoding="utf-8")
    plugin = col._CollectionPlugin()
    skipped: object = SimpleNamespace(outcome="skipped", nodeid="")
    assert _drive_make_wrapper(plugin, SimpleNamespace(path=target), skipped) is skipped
    assert skipped._p11c_nodeid == (str(target), False)
    session = MagicMock(spec=_pytest.Session)
    session.path = tmp_path
    session_report: object = SimpleNamespace(outcome="skipped", nodeid="")
    _drive_make_wrapper(plugin, session, session_report)
    assert session_report._p11c_nodeid == (str(tmp_path), True)


def test_collection_skip_make_mark_wins_over_pairing(tmp_path: Path) -> None:
    """R24-1: a stamped session skip resolves to the stamp, never the module."""
    from types import SimpleNamespace

    root = tmp_path / "root"
    root.mkdir()
    mod = tmp_path / "test_mod.py"
    mod.write_text("def test_case(): pass\n", encoding="utf-8")
    plugin = col._CollectionPlugin()
    plugin.pytest_collectstart(SimpleNamespace(nodeid="", path=mod))
    session_report = SimpleNamespace(outcome="skipped", nodeid="", longrepr="Skipped: no dice")
    session_report._p11c_nodeid = (str(root), True)
    plugin.pytest_collectreport(session_report)
    _finish(plugin, [])
    assert plugin.skips == [col.CollectedSkip(nodeid=str(root), reason="no dice")]


def test_collection_skip_session_mark_prefers_conftest_longrepr(
    tmp_path: Path,
) -> None:
    """R29-1 preserved: a session mark with a conftest tuple resolves to
    the raising conftest, not the session root."""
    from types import SimpleNamespace

    root = tmp_path / "root"
    root.mkdir()
    conftest = tmp_path / "conftest.py"
    conftest.write_text("# hook\n", encoding="utf-8")
    plugin = col._CollectionPlugin()
    report = SimpleNamespace(
        outcome="skipped",
        nodeid="",
        longrepr=(str(conftest), 7, "Skipped: hook says no"),
    )
    report._p11c_nodeid = (str(root), True)
    plugin.pytest_collectreport(report)
    _finish(plugin, [])
    assert plugin.skips == [col.CollectedSkip(nodeid=str(conftest), reason="hook says no")]


def test_collect_items_shared_helper_skips_stay_distinct(tmp_path: Path) -> None:
    """R22-3 end to end: two files skipping from one shared helper keep
    both records, each naming its own module."""
    root = tmp_path / "root"
    root.mkdir()
    first = tmp_path / "test_xts.py"
    second = tmp_path / "test_ccm.py"
    helper = tmp_path / "acvp_loader.py"
    helper.write_text(
        "import pytest\n"
        "\n"
        "def require_vectors():\n"
        '    pytest.skip("vectors unavailable", allow_module_level=True)\n',
        encoding="utf-8",
    )
    for target in (first, second):
        target.write_text(
            "from acvp_loader import require_vectors\nrequire_vectors()\ndef test_never(): pass\n",
            encoding="utf-8",
        )
    env = {
        **os.environ,
        "PKCS11_CHECK_NO_COLLECTION_CACHE": "1",
        "PYTHONPATH": str(tmp_path),
    }
    items, skips = collect_pytest_items_with_skips(
        [str(first), str(second)], ["--rootdir", str(root)], env=env
    )
    assert items == []
    assert skips == [
        CollectedSkip(nodeid=str(first), reason="vectors unavailable"),
        CollectedSkip(nodeid=str(second), reason="vectors unavailable"),
    ]


def test_collect_items_generate_tests_skips_stay_per_module(tmp_path: Path) -> None:
    """R30-1 end to end: a conftest hook skipping two modules keeps both
    module records (no collapse onto the conftest), even when a -p plugin
    toggles tracing and thereby removes hook-call monitoring."""
    root = tmp_path / "root"
    root.mkdir()
    (tmp_path / "conftest.py").write_text(
        "import pytest\n"
        "\n"
        "def pytest_generate_tests(metafunc):\n"
        '    pytest.skip("vectors unavailable", allow_module_level=True)\n',
        encoding="utf-8",
    )
    first = tmp_path / "test_one.py"
    second = tmp_path / "test_two.py"
    for target in (first, second):
        target.write_text("def test_never(): pass\n", encoding="utf-8")
    (tmp_path / "tracing_toggle.py").write_text(
        "import pytest\n"
        "\n"
        "_undos = []\n"
        "\n"
        "@pytest.hookimpl(tryfirst=True)\n"
        "def pytest_configure(config):\n"
        "    _undos.append(config.pluginmanager.enable_tracing())\n"
        "\n"
        "def pytest_sessionstart(session):\n"
        "    while _undos:\n"
        "        _undos.pop()()\n",
        encoding="utf-8",
    )
    env = {
        **os.environ,
        "PKCS11_CHECK_NO_COLLECTION_CACHE": "1",
        "PYTHONPATH": str(tmp_path),
    }
    items, skips = collect_pytest_items_with_skips(
        [str(first), str(second)],
        ["--rootdir", str(root), "--confcutdir", str(tmp_path), "-p", "tracing_toggle"],
        env=env,
    )
    assert items == []
    assert skips == [
        CollectedSkip(nodeid=str(first), reason="vectors unavailable"),
        CollectedSkip(nodeid=str(second), reason="vectors unavailable"),
    ]


def test_collect_items_forced_rootdir_skip_names_module(tmp_path: Path) -> None:
    """R24-1 end to end: a cross-rootdir skipped target resolves to itself."""
    root = tmp_path / "root"
    root.mkdir()
    target = tmp_path / "test_skipped_mod.py"
    target.write_text(
        "import pytest\n"
        'pytest.skip("vectors not cloned", allow_module_level=True)\n'
        "def test_never(): pass\n",
        encoding="utf-8",
    )
    env = {**os.environ, "PKCS11_CHECK_NO_COLLECTION_CACHE": "1"}
    items, skips = collect_pytest_items_with_skips([str(target)], ["--rootdir", str(root)], env=env)
    assert items == []
    assert skips == [CollectedSkip(nodeid=str(target), reason="vectors not cloned")]


@pytest.mark.parametrize("priority", ["", ", tryfirst=True"])
def test_collect_items_replacing_plugin_session_skip_not_module(
    tmp_path: Path, priority: str
) -> None:
    """R26-1/R27-1 end to end: a -p wrapper replacing the session report
    with a skip attributes to the session root at any wrapper priority,
    never the successful module."""
    root = tmp_path / "root"
    root.mkdir()
    target = tmp_path / "test_external.py"
    target.write_text("def test_case(): pass\n", encoding="utf-8")
    plug = tmp_path / "replacing_plugin.py"
    plug.write_text(
        "import pytest\n"
        "from _pytest.reports import CollectReport\n"
        "\n"
        f"@pytest.hookimpl(wrapper=True{priority})\n"
        "def pytest_make_collect_report(collector):\n"
        "    from _pytest.main import Session\n"
        "    report = yield\n"
        "    if isinstance(collector, Session):\n"
        "        return CollectReport(\n"
        '            collector.nodeid, "skipped", "Skipped: session says no", []\n'
        "        )\n"
        "    return report\n",
        encoding="utf-8",
    )
    env = {
        **os.environ,
        "PKCS11_CHECK_NO_COLLECTION_CACHE": "1",
        "PYTHONPATH": str(tmp_path),
    }
    items, skips = collect_pytest_items_with_skips(
        [f"{target}::test_case"],
        ["--rootdir", str(root), "-p", "replacing_plugin"],
        env=env,
    )
    assert items == []
    assert skips == [CollectedSkip(nodeid=str(root), reason="session says no")]


def test_collect_items_teardown_plus_replacer_still_attributes_session(
    tmp_path: Path,
) -> None:
    """R31-1 end to end: startup tracing teardown plus a tryfirst
    replacing wrapper still attributes the session skip to the session
    root -- monitoring registers at collection entry, after teardown."""
    root = tmp_path / "root"
    root.mkdir()
    target = tmp_path / "test_external.py"
    target.write_text("def test_case(): pass\n", encoding="utf-8")
    plug = tmp_path / "teardown_replacer.py"
    plug.write_text(
        "import pytest\n"
        "from _pytest.reports import CollectReport\n"
        "\n"
        "_undos = []\n"
        "\n"
        "@pytest.hookimpl(tryfirst=True)\n"
        "def pytest_configure(config):\n"
        "    _undos.append(config.pluginmanager.enable_tracing())\n"
        "\n"
        "def pytest_sessionstart(session):\n"
        "    while _undos:\n"
        "        _undos.pop()()\n"
        "\n"
        "@pytest.hookimpl(wrapper=True, tryfirst=True)\n"
        "def pytest_make_collect_report(collector):\n"
        "    from _pytest.main import Session\n"
        "    report = yield\n"
        "    if isinstance(collector, Session):\n"
        "        return CollectReport(\n"
        '            collector.nodeid, "skipped", "Skipped: session says no", []\n'
        "        )\n"
        "    return report\n",
        encoding="utf-8",
    )
    env = {
        **os.environ,
        "PKCS11_CHECK_NO_COLLECTION_CACHE": "1",
        "PYTHONPATH": str(tmp_path),
    }
    items, skips = collect_pytest_items_with_skips(
        [f"{target}::test_case"],
        ["--rootdir", str(root), "-p", "teardown_replacer"],
        env=env,
    )
    assert items == []
    assert skips == [CollectedSkip(nodeid=str(root), reason="session says no")]


def test_collect_items_with_skips_matches_legacy_items(tmp_path: Path) -> None:
    """R18-2a: the combined API returns the same items as the legacy one."""
    target = tmp_path / "test_demo.py"
    target.write_text(
        "def test_case():\n    assert True\n",
        encoding="utf-8",
    )
    env = {**os.environ, "PKCS11_CHECK_NO_COLLECTION_CACHE": "1"}
    items, skips = collect_pytest_items_with_skips([str(target)], [], env=env)
    assert skips == []
    assert items == collect_pytest_item_metadata([str(target)], [], env=env)
    assert len(items) == 1


def test_collection_manifest_skips_round_trip(tmp_path: Path) -> None:
    """R18-2a: skips survive a manifest round trip; legacy load ignores them."""
    manifest_path = tmp_path / "collection.json"
    items = [
        CollectedPytestItem(
            nodeid="test_demo.py::test_case",
            file_path=str((tmp_path / "test_demo.py").resolve()),
            markers=[],
        )
    ]
    skips = [CollectedSkip(nodeid="test_skipped.py", reason="vectors not cloned")]
    save_collection_manifest(manifest_path, items, skips)
    assert load_collection_manifest_with_skips(manifest_path) == (items, skips)
    assert load_collection_manifest(manifest_path) == items


def test_collection_manifest_missing_skips_means_none(tmp_path: Path) -> None:
    """R18-2a: old manifests without the skips key load with no skips."""
    manifest_path = tmp_path / "collection.json"
    manifest_path.write_text('{"items": []}\n', encoding="utf-8")
    assert load_collection_manifest_with_skips(manifest_path) == ([], [])


@pytest.mark.parametrize(
    "skips_payload",
    [
        {"nodeid": "x.py"},
        {"reason": "why"},
        {"nodeid": 1, "reason": "why"},
        {"nodeid": "x.py", "reason": None},
        "not-an-object",
    ],
)
def test_collection_manifest_malformed_skips_raise(tmp_path: Path, skips_payload: object) -> None:
    """R18-2a: malformed skip records fail loudly, like malformed items."""
    manifest_path = tmp_path / "collection.json"
    manifest_path.write_text(
        json.dumps({"items": [], "collection_skips": [skips_payload]}), encoding="utf-8"
    )
    with pytest.raises(ValueError, match="skip"):
        load_collection_manifest_with_skips(manifest_path)


def test_collection_digest_invalidates_on_external_target_edit(tmp_path: Path) -> None:
    """R19-2: editing an external target file changes the cache digest."""
    target = tmp_path / "test_external.py"
    target.write_text("def test_one(): pass\n", encoding="utf-8")
    before = col._collection_inputs_digest([str(target)], [])
    assert before is not None
    target.write_text("def test_one(): pass\ndef test_two_added(): pass\n", encoding="utf-8")
    after = col._collection_inputs_digest([str(target)], [])
    assert after is not None
    assert before != after


def test_collection_digest_covers_nodeid_and_dir_targets(tmp_path: Path) -> None:
    """R19-2: nodeid targets hash their file; dir targets hash their trees."""
    target = tmp_path / "test_external.py"
    target.write_text("def test_one(): pass\n", encoding="utf-8")
    nodeid_before = col._collection_inputs_digest([f"{target}::test_one"], [])
    dir_before = col._collection_inputs_digest([str(tmp_path)], [])
    target.write_text("def test_one(): pass\ndef test_two_added(): pass\n", encoding="utf-8")
    assert col._collection_inputs_digest([f"{target}::test_one"], []) != nodeid_before
    assert col._collection_inputs_digest([str(tmp_path)], []) != dir_before


def test_collection_digest_invalidates_on_ancestor_conftest_edit(tmp_path: Path) -> None:
    """R20-2: editing a conftest.py or config above a file target rekeys."""
    target = tmp_path / "test_external.py"
    target.write_text("def test_one(): pass\n", encoding="utf-8")
    conftest = tmp_path / "conftest.py"
    conftest.write_text("# empty\n", encoding="utf-8")
    before = col._collection_inputs_digest([str(target)], [])
    assert before is not None
    conftest.write_text("# edited: markers for the suite below\n", encoding="utf-8")
    assert col._collection_inputs_digest([str(target)], []) != before
    config = tmp_path / "pytest.ini"
    config.write_text("[pytest]\n", encoding="utf-8")
    middle = col._collection_inputs_digest([str(target)], [])
    assert middle is not None and middle != before
    config.write_text("[pytest]\nmarkers = smoke: a smoke test\n", encoding="utf-8")
    assert col._collection_inputs_digest([str(target)], []) != middle


@pytest.mark.parametrize(
    "config_name",
    ["pytest.toml", ".pytest.toml", ".pytest.ini", "pyproject.toml", "tox.ini", "setup.cfg"],
)
def test_collection_digest_invalidates_on_ancestor_config_edit(
    tmp_path: Path, config_name: str
) -> None:
    """R21-2: every pytest config name above a target rekeys on edit."""
    target = tmp_path / "test_external.py"
    target.write_text("def test_one(): pass\n", encoding="utf-8")
    config = tmp_path / config_name
    config.write_text("# v1\n", encoding="utf-8")
    before = col._collection_inputs_digest([str(target)], [])
    assert before is not None
    config.write_text("# v1 with more content\n", encoding="utf-8")
    assert col._collection_inputs_digest([str(target)], []) != before


def test_collection_digest_invalidates_on_dash_c_config_edit(tmp_path: Path) -> None:
    """R22-2: editing a -c/--config-file config rekeys (all flag forms)."""
    target = tmp_path / "test_external.py"
    target.write_text("def test_one(): pass\n", encoding="utf-8")
    config = tmp_path / "selected.ini"
    config.write_text("[pytest]\naddopts = -k test_one\n", encoding="utf-8")
    arg_forms = [
        ["-c", str(config)],
        [f"-c{config}"],
        [f"-c={config}"],
        [f"--config-file={config}"],
        ["--config-file", str(config)],
        ["-qc", str(config)],
        [f"-qc{config}"],
    ]
    for args in arg_forms:
        before = col._collection_inputs_digest([str(target)], args)
        assert before is not None
        config.write_text("[pytest]\naddopts = -k test_one\nmarkers = x: y\n", encoding="utf-8")
        after = col._collection_inputs_digest([str(target)], args)
        assert after is not None and after != before
        config.write_text("[pytest]\naddopts = -k test_one\n", encoding="utf-8")


def test_collection_digest_keys_pytest_addopts(tmp_path: Path) -> None:
    """R22-2: the addopts string itself rekeys, and so does its -c file."""
    target = tmp_path / "test_external.py"
    target.write_text("def test_one(): pass\n", encoding="utf-8")
    base = col._collection_inputs_digest([str(target)], [], pytest_addopts="")
    assert base is not None
    assert col._collection_inputs_digest([str(target)], [], pytest_addopts="-k foo") != base
    config = tmp_path / "selected.ini"
    config.write_text("[pytest]\n", encoding="utf-8")
    # R23-4: quote the path: shlex would eat raw Windows backslashes.
    addopts = f'-c "{config}"'
    before = col._collection_inputs_digest([str(target)], [], pytest_addopts=addopts)
    assert before is not None
    config.write_text("[pytest]\naddopts = -k test_one\n", encoding="utf-8")
    assert col._collection_inputs_digest([str(target)], [], pytest_addopts=addopts) != before


def test_collection_recollects_after_external_target_edit(
    tmp_path: Path, isolated_collection_args: list[str]
) -> None:
    """R19-2 end to end: a new matching test is collected, never stale-hit."""
    from unittest.mock import patch

    first = tmp_path / "test_first.py"
    second = tmp_path / "test_second.py"
    first.write_text("def test_match_me(): pass\n", encoding="utf-8")
    second.write_text("def test_unrelated(): pass\n", encoding="utf-8")
    cache_env = {
        key: value for key, value in os.environ.items() if key != "PKCS11_CHECK_NO_COLLECTION_CACHE"
    }
    args = [*isolated_collection_args, "-k", "match_me"]
    # Warm the cache, then add a matching test to the second file.
    targets = [str(first), str(second)]
    initial = collect_pytest_item_metadata(targets, args, env=cache_env)
    assert len(initial) == 1
    with patch.object(col, "_run_collection_helper", wraps=col._run_collection_helper) as collect:
        assert collect_pytest_item_metadata(targets, args, env=cache_env) == initial
        collect.assert_not_called()
    second.write_text(
        "def test_unrelated(): pass\ndef test_match_me_too(): pass\n", encoding="utf-8"
    )
    items = collect_pytest_item_metadata(targets, args, env=cache_env)
    assert sorted(item.nodeid.split("::")[-1] for item in items) == [
        "test_match_me",
        "test_match_me_too",
    ]


def test_collection_recollects_after_conftest_marks_new_file(
    tmp_path: Path, isolated_collection_args: list[str]
) -> None:
    """R20-2 end to end: a conftest edit that marks a new file invalidates."""
    first = tmp_path / "test_first.py"
    second = tmp_path / "test_second.py"
    first.write_text("def test_alpha(): pass\n", encoding="utf-8")
    second.write_text("def test_beta(): pass\n", encoding="utf-8")
    conftest = tmp_path / "conftest.py"
    conftest.write_text(
        "import pytest\n"
        "\n"
        "def pytest_collection_modifyitems(items):\n"
        "    for item in items:\n"
        '        if item.path.name == "test_first.py":\n'
        "            item.add_marker(pytest.mark.smoke)\n",
        encoding="utf-8",
    )
    cache_env = {
        key: value for key, value in os.environ.items() if key != "PKCS11_CHECK_NO_COLLECTION_CACHE"
    }
    args = [*isolated_collection_args, "-m", "smoke"]
    assert len(collect_pytest_item_metadata([str(first), str(second)], args, env=cache_env)) == 1
    conftest.write_text(
        "import pytest\n"
        "\n"
        "def pytest_collection_modifyitems(items):\n"
        "    for item in items:\n"
        "        item.add_marker(pytest.mark.smoke)\n",
        encoding="utf-8",
    )
    items = collect_pytest_item_metadata([str(first), str(second)], args, env=cache_env)
    assert len(items) == 2


def test_collection_recollects_after_addopts_config_broadens_k(tmp_path: Path) -> None:
    """R22-2 end to end: broadening -k inside a PYTEST_ADDOPTS -c file
    invalidates the warm cache instead of serving the stale selection."""
    first = tmp_path / "test_alpha.py"
    second = tmp_path / "test_beta.py"
    first.write_text("def test_alpha(): pass\n", encoding="utf-8")
    second.write_text("def test_beta(): pass\n", encoding="utf-8")
    config = tmp_path / "selected.ini"
    config.write_text("[pytest]\naddopts = -k test_alpha\n", encoding="utf-8")

    def _env() -> dict[str, str]:
        env = {
            key: value
            for key, value in os.environ.items()
            if key != "PKCS11_CHECK_NO_COLLECTION_CACHE"
        }
        # R23-4: quote the path: shlex would eat raw Windows backslashes.
        env["PYTEST_ADDOPTS"] = f'-c "{config}"'
        return env

    targets = [str(first), str(second)]
    assert len(collect_pytest_item_metadata(targets, [], env=_env())) == 1
    config.write_text("[pytest]\naddopts = -k 'test_alpha or test_beta'\n", encoding="utf-8")
    items = collect_pytest_item_metadata(targets, [], env=_env())
    assert sorted(item.nodeid.split("::")[-1] for item in items) == [
        "test_alpha",
        "test_beta",
    ]


# --- 0.3.8 Task 2 slice 1: literal target transport ---


def test_collection_main_transports_targets_literally(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The in-process collector passes literal `./`-paths to pytest.main."""
    import sys

    import pytest as _pytest

    seen: list[list[str]] = []

    def fake_main(args: list[str], **kwargs: object) -> int:
        seen.append(list(args))
        return 0

    input_path = tmp_path / "in.json"
    output_path = tmp_path / "out.json"
    input_path.write_text(
        json.dumps({"targets": ["@evil", "-s", "a.py"], "pytest_args": []}),
        encoding="utf-8",
    )
    monkeypatch.setattr(_pytest, "main", fake_main, raising=False)
    monkeypatch.setattr(
        sys,
        "argv",
        ["collection", "--input", str(input_path), "--output", str(output_path)],
    )
    with pytest.raises(SystemExit) as excinfo:
        col.main()
    assert excinfo.value.code == 0
    assert seen and seen[0][:3] == ["./@evil", "./-s", "a.py"]


def test_structured_collection_refuses_shared_id_across_files(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Same node-id from two files refuses with owner evidence (live)."""
    from pkcs11_check.core.nodeids import AmbiguousCollectionError

    for pkg in ("left_pkg", "right_pkg"):
        directory = tmp_path / pkg
        directory.mkdir()
        (directory / "__init__.py").write_text("", encoding="utf-8")
        (directory / "test_demo.py").write_text(
            "def test_case():\n    assert True\n", encoding="utf-8"
        )
    elsewhere = tmp_path / "elsewhere"
    elsewhere.mkdir()
    monkeypatch.chdir(tmp_path)
    import os

    env = dict(os.environ)
    env["PKCS11_CHECK_NO_COLLECTION_CACHE"] = "1"
    with pytest.raises(AmbiguousCollectionError, match="test_demo.py::test_case"):
        collect_pytest_items_with_skips(
            ["left_pkg", "right_pkg"],
            ["--rootdir", str(elsewhere)],
            env=env,
        )


def _drive_reconcile(
    plugin: col._CollectionPlugin,
    *,
    raw_results: list[list[object]],
    pre: list[object] | None,
    deselected: list[object] | None = None,
    final: list[object] | None,
    failed_report: bool = False,
) -> None:
    """Drive the completion observers with fakes (slice 3b)."""
    from types import SimpleNamespace

    for result in raw_results:
        plugin.pytest_collectreport(
            SimpleNamespace(
                outcome="failed" if failed_report else "passed",
                nodeid="test_mod.py",
                longrepr="",
                result=result,
            )
        )
    if pre is not None:
        plugin.pytest_collection_modifyitems(
            session=SimpleNamespace(), config=None, items=list(pre)
        )
    for item in deselected or []:
        plugin.pytest_deselected([item])
    if final is not None:
        _finish(plugin, final)


def _raw_item() -> object:
    """A fake collected node that passes the Item check."""
    from unittest.mock import MagicMock

    import pytest as _pytest

    item = MagicMock(spec=_pytest.Item)
    return item


def test_completion_clean_run_proves_count(tmp_path: Path) -> None:
    """raw == pre == final, rc 0 -> complete with the final count."""

    plugin = col._CollectionPlugin()
    raw = [_raw_item(), _raw_item()]
    _drive_reconcile(
        plugin,
        raw_results=[raw],
        pre=list(raw),
        final=[_fake_item("a.py::t", tmp_path / "a.py")] * 2,
    )
    signal = plugin.collection_completeness(0)
    assert (signal.completed, signal.count) == (True, 2)


def test_completion_legit_deselect_counts_final(tmp_path: Path) -> None:
    """-k style deselection: raw == final + deselected -> complete, count 2."""

    plugin = col._CollectionPlugin()
    raw = [_raw_item(), _raw_item(), _raw_item()]
    _drive_reconcile(
        plugin,
        raw_results=[raw],
        pre=list(raw),
        deselected=[raw[0]],
        final=[_fake_item("a.py::t", tmp_path / "a.py")] * 2,
    )
    signal = plugin.collection_completeness(0)
    assert (signal.completed, signal.count) == (True, 2)


def test_completion_evil_clear_is_unprovable() -> None:
    """A modifyitems hook clearing items breaks raw == final -> refuse."""
    plugin = col._CollectionPlugin()
    raw = [_raw_item(), _raw_item()]
    _drive_reconcile(plugin, raw_results=[raw], pre=list(raw), final=[])
    signal = plugin.collection_completeness(0)
    assert (signal.completed, signal.count) == (False, None)


def test_completion_tryfirst_evil_shows_as_raw_pre_split() -> None:
    """An earlier tryfirst hook clearing first shows raw != pre -> refuse."""
    plugin = col._CollectionPlugin()
    raw = [_raw_item(), _raw_item()]
    _drive_reconcile(plugin, raw_results=[raw], pre=[], final=[])
    signal = plugin.collection_completeness(0)
    assert (signal.completed, signal.count) == (False, None)


def test_completion_missing_finish_is_unprovable() -> None:
    """Exit inside modifyitems: no finish -> refuse whatever rc says."""
    plugin = col._CollectionPlugin()
    raw = [_raw_item(), _raw_item()]
    _drive_reconcile(plugin, raw_results=[raw], pre=list(raw), final=None)
    signal = plugin.collection_completeness(3)
    assert (signal.completed, signal.count) == (False, None)


def test_completion_short_circuited_modifyitems_is_unprovable() -> None:
    """Our tryfirst never ran (short-circuit) -> refuse even with finish."""

    plugin = col._CollectionPlugin()
    _drive_reconcile(plugin, raw_results=[[]], pre=None, final=[])
    signal = plugin.collection_completeness(0)
    assert (signal.completed, signal.count) == (False, None)


def test_completion_failed_report_is_unprovable(tmp_path: Path) -> None:
    """A failed collect report poisons completion even when numbers match."""

    plugin = col._CollectionPlugin()
    raw = [_raw_item()]
    _drive_reconcile(
        plugin,
        raw_results=[raw],
        pre=list(raw),
        final=[_fake_item("a.py::t", tmp_path / "a.py")],
        failed_report=True,
    )
    signal = plugin.collection_completeness(0)
    assert (signal.completed, signal.count) == (False, None)


def test_completion_empty_dir_proves_zero() -> None:
    """No reports, empty flow, rc 5 -> complete with count 0."""
    plugin = col._CollectionPlugin()
    _drive_reconcile(plugin, raw_results=[], pre=[], final=[])
    signal = plugin.collection_completeness(5)
    assert (signal.completed, signal.count) == (True, 0)


def test_completion_nonzero_rc_is_unprovable(tmp_path: Path) -> None:
    """Collection errors (rc 2) refuse even when the flow completed."""

    plugin = col._CollectionPlugin()
    raw = [_raw_item()]
    _drive_reconcile(
        plugin,
        raw_results=[raw],
        pre=list(raw),
        final=[_fake_item("a.py::t", tmp_path / "a.py")],
    )
    signal = plugin.collection_completeness(2)
    assert (signal.completed, signal.count) == (False, None)


def test_completion_injected_item_is_unprovable(tmp_path: Path) -> None:
    """A modifyitems hook adding items breaks raw == final -> refuse."""

    plugin = col._CollectionPlugin()
    raw = [_raw_item(), _raw_item()]
    _drive_reconcile(
        plugin,
        raw_results=[raw],
        pre=list(raw),
        final=[_fake_item("a.py::t", tmp_path / "a.py")] * 3,
    )
    signal = plugin.collection_completeness(0)
    assert (signal.completed, signal.count) == (False, None)


def test_manifest_completion_round_trip(tmp_path: Path) -> None:
    """save/load carry the completion signal (3b-2 transport)."""
    from pkcs11_check.core.collection import CollectionCompletion

    manifest = tmp_path / "manifest.json"
    completion = CollectionCompletion(
        completed=True,
        count=2,
        exit_code=0,
        raw=2,
        pre=2,
        final=2,
        deselected=0,
        collect_failed=False,
    )
    col.save_collection_manifest(manifest, [], [], completion=completion)
    assert col.load_collection_completed(manifest) == completion


def test_manifest_completion_missing_is_legacy(tmp_path: Path) -> None:
    """Manifests predating the signal read None (planning-only legacy)."""
    manifest = tmp_path / "manifest.json"
    col.save_collection_manifest(manifest, [], [])
    assert col.load_collection_completed(manifest) is None


def test_helper_manifest_marks_clean_collection_complete(tmp_path: Path) -> None:
    """Live helper: a clean collect writes completed=True (3b-2)."""
    import json
    import subprocess
    import sys

    target = tmp_path / "test_demo.py"
    target.write_text("def test_a(): pass\ndef test_b(): pass\n", encoding="utf-8")
    input_path = tmp_path / "input.json"
    output_path = tmp_path / "output.json"
    input_path.write_text(
        json.dumps({"targets": [str(target)], "pytest_args": []}), encoding="utf-8"
    )
    env = dict(os.environ)
    env["PKCS11_CHECK_NO_COLLECTION_CACHE"] = "1"
    completed = subprocess.run(
        [
            sys.executable,
            "-m",
            "pkcs11_check.core.collection",
            "--input",
            str(input_path),
            "--output",
            str(output_path),
        ],
        check=False,
        capture_output=True,
        text=True,
        encoding="utf-8",
        env=env,
        cwd=tmp_path,
    )
    assert completed.returncode == 0
    signal = col.load_collection_completed(output_path)
    assert signal is not None
    assert signal.completed is True
    assert signal.count == 2


def test_helper_manifest_marks_cleared_collection_unprovable(tmp_path: Path) -> None:
    """Live helper: a modifyitems hook clearing items writes completed=False."""
    import json
    import subprocess
    import sys

    target = tmp_path / "test_demo.py"
    target.write_text("def test_a(): pass\ndef test_b(): pass\n", encoding="utf-8")
    (tmp_path / "conftest.py").write_text(
        "def pytest_collection_modifyitems(items):\n    del items[:]\n",
        encoding="utf-8",
    )
    input_path = tmp_path / "input.json"
    output_path = tmp_path / "output.json"
    input_path.write_text(
        json.dumps({"targets": [str(target)], "pytest_args": []}), encoding="utf-8"
    )
    env = dict(os.environ)
    env["PKCS11_CHECK_NO_COLLECTION_CACHE"] = "1"
    completed = subprocess.run(
        [
            sys.executable,
            "-m",
            "pkcs11_check.core.collection",
            "--input",
            str(input_path),
            "--output",
            str(output_path),
        ],
        check=False,
        capture_output=True,
        text=True,
        encoding="utf-8",
        env=env,
        cwd=tmp_path,
    )
    # Exit-clear is rc-5-identical to deselect-all: only the reconciled
    # signals (raw=2 vs final=0) tell them apart.
    assert completed.returncode == 5
    signal = col.load_collection_completed(output_path)
    assert signal is not None
    assert signal.completed is False
    assert (signal.raw, signal.pre, signal.final, signal.deselected) == (2, 2, 0, 0)


def test_helper_manifest_marks_deselect_all_proved_zero(tmp_path: Path) -> None:
    """Live helper: -k matching nothing is rc 5 AND completed (proved zero)."""
    import json
    import subprocess
    import sys

    target = tmp_path / "test_demo.py"
    target.write_text("def test_a(): pass\ndef test_b(): pass\n", encoding="utf-8")
    input_path = tmp_path / "input.json"
    output_path = tmp_path / "output.json"
    input_path.write_text(
        json.dumps({"targets": [str(target)], "pytest_args": ["-k", "nomatch_xyz"]}),
        encoding="utf-8",
    )
    env = dict(os.environ)
    env["PKCS11_CHECK_NO_COLLECTION_CACHE"] = "1"
    completed = subprocess.run(
        [
            sys.executable,
            "-m",
            "pkcs11_check.core.collection",
            "--input",
            str(input_path),
            "--output",
            str(output_path),
        ],
        check=False,
        capture_output=True,
        text=True,
        encoding="utf-8",
        env=env,
        cwd=tmp_path,
    )
    assert completed.returncode == 5
    signal = col.load_collection_completed(output_path)
    assert signal is not None
    assert (signal.completed, signal.count) == (True, 0)
    assert (signal.raw, signal.pre, signal.final, signal.deselected) == (2, 2, 0, 2)


def test_authoritative_missing_manifest_is_unprovable(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A child writing no manifest yields items-less incomplete (fail-closed)."""
    import subprocess
    from types import SimpleNamespace

    target = tmp_path / "test_demo.py"
    target.write_text("def test_a(): pass\n", encoding="utf-8")

    def fake_run(cmd: list[str], **kwargs: object) -> SimpleNamespace:
        output = Path(cmd[cmd.index("--output") + 1])
        output.unlink(missing_ok=True)
        return SimpleNamespace(returncode=0, stdout="", stderr="")

    monkeypatch.setattr(subprocess, "run", fake_run)  # type: ignore[arg-type]
    items, skips, signal = col.collect_pytest_items_authoritative([str(target)], [])
    assert items == [] and skips == []
    assert signal.completed is False
    assert signal.count is None


def _bypass_tree(tmp_path: Path) -> Path:
    target = tmp_path / "test_demo.py"
    target.write_text("def test_keep(): pass\ndef test_drop(): pass\n", encoding="utf-8")
    skipped = tmp_path / "test_skipped_mod.py"
    skipped.write_text(
        'import pytest\npytest.skip("vectors not cloned", allow_module_level=True)\n',
        encoding="utf-8",
    )
    return target


def test_authoritative_ignores_cache_cold_and_warm(
    tmp_path: Path, isolated_collection_args: list[str]
) -> None:
    """Bypass determinism: identical (items + skips) cold and warm.

    A planning call between the two authoritative calls fills the
    cache; the authoritative path must not see it (the cache drops
    skips, so any read would lose the skipped collector). Ambient env
    throughout: an explicit env without the ambient DATA_DIR would
    bypass the planning cache too and fake the warm leg.
    """
    target = _bypass_tree(tmp_path)
    args = isolated_collection_args
    # Cross-drive Windows (CI: checkout on D:, tmp on C:) makes pytest emit
    # empty-head ids; the authoritative nodeid then carries the absolute
    # target spelling (tier-2 R8: P). Same drive stays basename-relative.
    head = target.name if Path.cwd().drive.lower() == target.drive.lower() else target.as_posix()
    cold_items, cold_skips, cold_signal = col.collect_pytest_items_authoritative(
        [str(target), str(tmp_path / "test_skipped_mod.py")], args, env=None
    )
    assert cold_signal.completed is True
    assert [item.nodeid for item in cold_items] == [
        f"{head}::test_keep",
        f"{head}::test_drop",
    ]
    assert len(cold_skips) == 1
    # Fill the cache through the planning path (items-only write),
    # then prove it served: the warm planning read keeps items but
    # drops skips (pre-existing planning-cache contract, not new).
    col.collect_pytest_items_with_skips(
        [str(target), str(tmp_path / "test_skipped_mod.py")], args, env=None
    )
    cached_items, cached_skips = col.collect_pytest_items_with_skips(
        [str(target), str(tmp_path / "test_skipped_mod.py")], args, env=None
    )
    assert len(cached_items) == 2
    assert cached_skips == []
    warm_items, warm_skips, warm_signal = col.collect_pytest_items_authoritative(
        [str(target), str(tmp_path / "test_skipped_mod.py")], args, env=None
    )
    assert warm_signal.completed is True
    assert [item.nodeid for item in warm_items] == [item.nodeid for item in cold_items]
    assert [skip.nodeid for skip in warm_skips] == [skip.nodeid for skip in cold_skips]


def test_authoritative_counts_each_deselection_fresh(
    tmp_path: Path, isolated_collection_args: list[str]
) -> None:
    """Same target twice with different -k subsets counts each honestly."""
    import os

    target = _bypass_tree(tmp_path)
    args = isolated_collection_args
    env = dict(os.environ)
    # Same cross-drive rule as above (tier-2 R8: P).
    head = target.name if Path.cwd().drive.lower() == target.drive.lower() else target.as_posix()
    keep_items, _, keep_signal = col.collect_pytest_items_authoritative(
        [str(target)], [*args, "-k", "test_keep"], env=env
    )
    drop_items, _, drop_signal = col.collect_pytest_items_authoritative(
        [str(target)], [*args, "-k", "test_drop"], env=env
    )
    assert keep_signal.completed is True and drop_signal.completed is True
    assert [item.nodeid for item in keep_items] == [f"{head}::test_keep"]
    assert [item.nodeid for item in drop_items] == [f"{head}::test_drop"]


def test_cached_colliding_items_refuse_on_reload(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A stale cache entry with colliding ids refuses instead of serving.

    Fresh collection refuses before caching, so colliding entries only
    exist from older writers; the reload path must still refuse loud.
    """
    import os

    from pkcs11_check.core.collection import CollectedPytestItem
    from pkcs11_check.core.nodeids import AmbiguousCollectionError

    left = tmp_path / "left" / "test_demo.py"
    right = tmp_path / "right" / "test_demo.py"
    for target in (left, right):
        target.parent.mkdir(parents=True)
        target.write_text("def test_case(): pass\n", encoding="utf-8")
    cache_dir = tmp_path / "cache"
    cache_dir.mkdir()
    monkeypatch.setattr(col, "_collection_cache_dir", lambda: cache_dir)
    targets = [str(left), str(right)]
    env = dict(os.environ)
    digest = col._collection_inputs_digest(
        targets, [], env.get("PKCS11_CHECK_DATA_DIR"), env.get("PYTEST_ADDOPTS", "")
    )
    assert digest is not None
    col._write_collection_cache(
        cache_dir / f"{digest}.json",
        [
            CollectedPytestItem("test_demo.py::test_case", str(left), []),
            CollectedPytestItem("test_demo.py::test_case", str(right), []),
        ],
    )
    with pytest.raises(AmbiguousCollectionError, match="2 row"):
        col.collect_pytest_items_with_skips(targets, [], env=env)


def test_helper_failure_path_decodes_lossily(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """F18 wiring survives the switch: the core captures lossily.

    Pins errors="replace" + utf-8 on the helper capture; the live
    companion proves a stray byte lands as U+FFFD end to end.
    """
    import subprocess
    from types import SimpleNamespace

    seen: dict[str, object] = {}

    def fake_run(cmd: list[str], **kwargs: object) -> SimpleNamespace:
        seen.update(kwargs)
        return SimpleNamespace(returncode=4, stdout="ok\n", stderr="bad\xffline")

    monkeypatch.setattr(subprocess, "run", fake_run)  # type: ignore[arg-type]
    with pytest.raises(ValueError, match="exit code 4"):
        col.collect_pytest_items_with_skips([str(tmp_path)], [], env=None)
    assert seen.get("errors") == "replace"
    assert seen.get("encoding") == "utf-8"


def test_helper_failure_message_replaces_stray_bytes_live(tmp_path: Path) -> None:
    """Live: a stray child byte lands as U+FFFD in the failure message.

    The byte rides `os.write` at interpreter exit (after pytest's
    capture teardown), so it reaches the parent pipe RAW in every
    locale — writes during collection go through pytest's display
    processing instead, which backslash-escapes them under C.
    """
    import os

    (tmp_path / "test_broken.py").write_text("def broken(:\n", encoding="utf-8")
    (tmp_path / "conftest.py").write_text(
        "import os, atexit\natexit.register(lambda: os.write(2, b'bad\\xffline\\n'))\n",
        encoding="utf-8",
    )
    env = dict(os.environ)
    env["PKCS11_CHECK_NO_COLLECTION_CACHE"] = "1"
    with pytest.raises(ValueError) as excinfo:
        col.collect_pytest_items_with_skips([str(tmp_path)], [], env=env)
    assert "bad\ufffdline" in str(excinfo.value)


def test_refuse_ambiguous_items_binds_head_ownership(tmp_path: Path) -> None:
    """Planning refusal triggers on shared heads, not just shared ids.

    Different-selector pairs (`t.py::a` + `t.py::b` from two files)
    would slip full-id keying and crash publication later, since the
    owner index keys by head (tier-1 F4).
    """
    from pkcs11_check.core.collection import CollectedPytestItem
    from pkcs11_check.core.nodeids import AmbiguousCollectionError

    left = tmp_path / "left" / "test_demo.py"
    right = tmp_path / "right" / "test_demo.py"
    for target in (left, right):
        target.parent.mkdir(parents=True)
        target.write_text("def test_case(): pass\n", encoding="utf-8")
    with pytest.raises(AmbiguousCollectionError, match="shared file head"):
        col._refuse_ambiguous_items(
            [
                CollectedPytestItem("test_demo.py::test_a", str(left), []),
                CollectedPytestItem("test_demo.py::test_b", str(right), []),
            ]
        )


# -- W2-F1: the digest walk descends symlinked directories (pytest collects
# them, so a walk that never keys them serves stale plans) --


def _w2_link_scene(tmp_path: Path) -> tuple[Path, Path]:
    """Suite with a nested symlinked subdir: suite/linksub -> real/sub/.

    Returns (suite, hidden test file). Skips where directory symlinks
    need privileges the environment does not grant (same convention as
    the symlinked-config tests).
    """
    suite = tmp_path / "suite"
    suite.mkdir()
    (suite / "test_top.py").write_text("def test_top(): pass\n", encoding="utf-8")
    real = tmp_path / "real" / "sub"
    real.mkdir(parents=True)
    hidden = real / "test_hidden.py"
    hidden.write_text("def test_hidden(): pass\n", encoding="utf-8")
    try:
        (suite / "linksub").symlink_to(real, target_is_directory=True)
    except OSError as exc:
        pytest.skip(f"directory symlinks unavailable in this environment: {exc}")
    return suite, hidden


def test_w2_nested_symlinked_subdir_edit_rekeys_parent_target(tmp_path: Path) -> None:
    """W2-F1: editing a test under a nested symlinked dir rekeys the digest."""
    suite, hidden = _w2_link_scene(tmp_path)
    before = col._collection_inputs_digest([str(suite)], [])
    assert before is not None
    hidden.write_text("def test_hidden(): pass\ndef test_hidden2(): pass\n", encoding="utf-8")
    assert col._collection_inputs_digest([str(suite)], []) != before


def test_w2_nested_symlinked_subdir_edit_rekeys_link_target(tmp_path: Path) -> None:
    """W2-F1: the same edit rekeys when the linked dir itself is the target."""
    suite, hidden = _w2_link_scene(tmp_path)
    link = suite / "linksub"
    before = col._collection_inputs_digest([str(link)], [])
    assert before is not None
    hidden.write_text("def test_hidden(): pass\ndef test_hidden2(): pass\n", encoding="utf-8")
    assert col._collection_inputs_digest([str(link)], []) != before


def test_w2_symlinked_subdir_edit_serves_fresh_plan(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """W2-F1 end-to-end: a warm hit after a linksub edit matches fresh."""
    cache_home = tmp_path / "cache-home"
    cache_home.mkdir()
    monkeypatch.setenv("XDG_CACHE_HOME", str(cache_home))
    monkeypatch.setenv("LOCALAPPDATA", str(cache_home))  # win32 cache root
    monkeypatch.delenv("PKCS11_CHECK_NO_COLLECTION_CACHE", raising=False)
    monkeypatch.chdir(tmp_path)
    suite, hidden = _w2_link_scene(tmp_path)
    env = dict(os.environ)
    env.pop("PYTEST_ADDOPTS", None)
    warm1, _ = collect_pytest_items_with_skips(["suite"], [], env=env)
    assert sorted(item.nodeid for item in warm1) == [
        "suite/linksub/test_hidden.py::test_hidden",
        "suite/test_top.py::test_top",
    ]
    hidden.write_text("def test_hidden(): pass\ndef test_hidden2(): pass\n", encoding="utf-8")
    warm2, _ = collect_pytest_items_with_skips(["suite"], [], env=env)
    fresh_env = dict(env, PKCS11_CHECK_NO_COLLECTION_CACHE="1")
    fresh2, _ = collect_pytest_items_with_skips(["suite"], [], env=fresh_env)
    assert [item.nodeid for item in warm2] == [item.nodeid for item in fresh2]
    assert "suite/linksub/test_hidden.py::test_hidden2" in [item.nodeid for item in warm2]


def test_w2_symlink_cycle_walk_terminates(tmp_path: Path) -> None:
    """W2-F1: the digest walk terminates on a directory-symlink cycle."""
    suite = tmp_path / "suite"
    sub = suite / "sub"
    sub.mkdir(parents=True)
    (suite / "test_t.py").write_text("def test_t(): pass\n", encoding="utf-8")
    (sub / "test_s.py").write_text("def test_s(): pass\n", encoding="utf-8")
    try:
        (sub / "cycle").symlink_to(suite, target_is_directory=True)
    except OSError as exc:
        pytest.skip(f"directory symlinks unavailable in this environment: {exc}")
    found = col._rglob_follow_symlinked_dirs(suite, "*.py")
    assert {p.name for p in found} == {"test_t.py", "test_s.py"}
    digest = col._collection_inputs_digest([str(suite)], [])
    assert digest is not None


def test_w2_symlink_cycle_serves_consistent_plan(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """W2-F1 end-to-end: a cycle terminates and warm matches fresh."""
    cache_home = tmp_path / "cache-home"
    cache_home.mkdir()
    monkeypatch.setenv("XDG_CACHE_HOME", str(cache_home))
    monkeypatch.setenv("LOCALAPPDATA", str(cache_home))  # win32 cache root
    monkeypatch.delenv("PKCS11_CHECK_NO_COLLECTION_CACHE", raising=False)
    monkeypatch.chdir(tmp_path)
    suite = tmp_path / "suite"
    sub = suite / "sub"
    sub.mkdir(parents=True)
    (suite / "test_t.py").write_text("def test_t(): pass\n", encoding="utf-8")
    (sub / "test_s.py").write_text("def test_s(): pass\n", encoding="utf-8")
    try:
        (sub / "cycle").symlink_to(suite, target_is_directory=True)
    except OSError as exc:
        pytest.skip(f"directory symlinks unavailable in this environment: {exc}")
    env = dict(os.environ)
    env.pop("PYTEST_ADDOPTS", None)
    warm, _ = collect_pytest_items_with_skips(["suite"], [], env=env)
    fresh_env = dict(env, PKCS11_CHECK_NO_COLLECTION_CACHE="1")
    fresh, _ = collect_pytest_items_with_skips(["suite"], [], env=fresh_env)
    assert [item.nodeid for item in warm] == [item.nodeid for item in fresh]
    assert "suite/test_t.py::test_t" in [item.nodeid for item in warm]
    assert "suite/sub/test_s.py::test_s" in [item.nodeid for item in warm]


def test_w2_walk_matches_rglob_on_plain_tree(tmp_path: Path) -> None:
    """W2-F1: without symlinked dirs the walk equals rglob (plain-identical).

    Covers odd names (a directory named *.py, hidden files, mixed case)
    plus a hardlinked file: same SET as rglob for every pattern the
    digest uses, so plain-tree digests are byte-identical to today.
    """
    root = tmp_path / "tree"
    (root / "sub" / "deep").mkdir(parents=True)
    (root / "test_a.py").write_text("x = 1\n", encoding="utf-8")
    (root / "sub" / "test_b.py").write_text("x = 2\n", encoding="utf-8")
    (root / "sub" / "deep" / "data.json").write_text("{}\n", encoding="utf-8")
    (root / ".hidden.py").write_text("x = 3\n", encoding="utf-8")
    (root / "UPPER.PY").write_text("x = 4\n", encoding="utf-8")
    odd = root / "odd.py"
    odd.mkdir()
    (odd / "test_inside.py").write_text("x = 5\n", encoding="utf-8")
    (root / "notes.txt").write_text("plain\n", encoding="utf-8")
    try:
        os.link(root / "test_a.py", root / "sub" / "test_a_hardlink.py")
    except OSError as exc:
        pytest.skip(f"hardlinks unavailable in this environment: {exc}")
    for pattern in ("*.py", "*.json", "*"):
        assert set(col._rglob_follow_symlinked_dirs(root, pattern)) == set(root.rglob(pattern)), (
            pattern
        )


# -- X2 (wide findings 6-8): walk identity, alias removal, addopts targets --


class _ScandirCtx:
    """Context-manager iterable over pre-listed scandir entries."""

    def __init__(self, entries: list[object]) -> None:
        self._entries = entries

    def __enter__(self) -> list[object]:
        return self._entries

    def __exit__(self, *exc: object) -> None:
        return None


class _ZeroStatEntry:
    """DirEntry stand-in whose stat fields are zero, as on Windows (X2-6)."""

    def __init__(self, real: object) -> None:
        self._real = real

    @property
    def name(self) -> str:
        return str(self._real.name)  # type: ignore[attr-defined]

    @property
    def path(self) -> str:
        return str(self._real.path)  # type: ignore[attr-defined]

    def is_symlink(self) -> bool:
        return bool(self._real.is_symlink())  # type: ignore[attr-defined]

    def is_dir(self, *, follow_symlinks: bool = True) -> bool:
        return bool(self._real.is_dir(follow_symlinks=follow_symlinks))  # type: ignore[attr-defined]

    def stat(self, *, follow_symlinks: bool = True) -> object:
        from types import SimpleNamespace

        return SimpleNamespace(st_dev=0, st_ino=0)

    def inode(self) -> int:
        return 0


def _x2_two_subtrees(tmp_path: Path) -> Path:
    root = tmp_path / "tree"
    (root / "case0").mkdir(parents=True)
    (root / "case1").mkdir()
    (root / "case0" / "test_a.py").write_text("def test_a(): pass\n", encoding="utf-8")
    (root / "case1" / "test_b.py").write_text("def test_b(): pass\n", encoding="utf-8")
    return root


def test_x2_walk_keys_both_subtrees_with_zeroed_direntry_stat(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """X2-6: zeroed DirEntry fields (Windows) must not merge sibling dirs."""
    root = _x2_two_subtrees(tmp_path)
    real_scandir = os.scandir

    def fake_scandir(path: object = ".") -> _ScandirCtx:
        with real_scandir(path) as iterator:  # type: ignore[arg-type]
            return _ScandirCtx([_ZeroStatEntry(entry) for entry in iterator])

    monkeypatch.setattr(os, "scandir", fake_scandir)
    found = col._rglob_follow_symlinked_dirs(root, "*.py")
    assert {p.name for p in found} == {"test_a.py", "test_b.py"}
    assert col._collection_inputs_digest([str(root)], []) is not None


def test_x2_walk_stat_failure_descends_directory_once(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """X2-6: an os.stat failure keys the directory by spelling, never crashes."""
    root = _x2_two_subtrees(tmp_path)
    failing = root / "case1"
    real_stat = os.stat

    def fake_stat(path: object, *args: object, **kwargs: object) -> object:
        if Path(str(path)) == failing:
            raise OSError("simulated stat failure")
        return real_stat(path, *args, **kwargs)  # type: ignore[arg-type]

    monkeypatch.setattr(os, "stat", fake_stat)
    found = col._rglob_follow_symlinked_dirs(root, "*.py")
    assert {p.name for p in found} == {"test_a.py", "test_b.py"}


def _x2_both_spellings_scene(tmp_path: Path) -> tuple[Path, Path]:
    """Suite holding both real/sub and linksub -> real/sub (X2-7)."""
    suite = tmp_path / "suite"
    suite.mkdir()
    (suite / "test_top.py").write_text("def test_top(): pass\n", encoding="utf-8")
    real = suite / "real" / "sub"
    real.mkdir(parents=True)
    hidden = real / "test_hidden.py"
    hidden.write_text("def test_hidden(): pass\n", encoding="utf-8")
    try:
        (suite / "linksub").symlink_to(real, target_is_directory=True)
    except OSError as exc:
        pytest.skip(f"directory symlinks unavailable in this environment: {exc}")
    return suite, hidden


def _x2_real_first_scandir(monkeypatch: pytest.MonkeyPatch) -> None:
    """Deterministic walk order: the real directory precedes the alias."""
    real_scandir = os.scandir

    def fake_scandir(path: object = ".") -> _ScandirCtx:
        with real_scandir(path) as iterator:  # type: ignore[arg-type]
            entries = list(iterator)
        entries.sort(key=lambda entry: {"real": 0, "linksub": 1}.get(entry.name, 2))
        return _ScandirCtx(entries)

    monkeypatch.setattr(os, "scandir", fake_scandir)


def test_x2_walk_keys_both_alias_spellings(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """X2-7: a non-nested alias is walked under its own spelling too."""
    suite, _hidden = _x2_both_spellings_scene(tmp_path)
    _x2_real_first_scandir(monkeypatch)
    found = col._rglob_follow_symlinked_dirs(suite, "*.py")
    assert suite / "real" / "sub" / "test_hidden.py" in found
    assert suite / "linksub" / "test_hidden.py" in found


def test_x2_alias_removal_rekeys_digest(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """X2-7: removing the alias spelling changes the digest."""
    suite, _hidden = _x2_both_spellings_scene(tmp_path)
    _x2_real_first_scandir(monkeypatch)
    before = col._collection_inputs_digest([str(suite)], [])
    assert before is not None
    (suite / "linksub").unlink()
    assert col._collection_inputs_digest([str(suite)], []) != before


def test_x2_alias_removal_serves_fresh_plan(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """X2-7 end-to-end: a warm hit after alias removal matches fresh."""
    cache_home = tmp_path / "cache-home"
    cache_home.mkdir()
    monkeypatch.setenv("XDG_CACHE_HOME", str(cache_home))
    monkeypatch.setenv("LOCALAPPDATA", str(cache_home))
    monkeypatch.delenv("PKCS11_CHECK_NO_COLLECTION_CACHE", raising=False)
    monkeypatch.chdir(tmp_path)
    suite, _hidden = _x2_both_spellings_scene(tmp_path)
    env = dict(os.environ)
    env.pop("PYTEST_ADDOPTS", None)
    warm1, _ = collect_pytest_items_with_skips(["suite"], [], env=env)
    nodeids1 = [item.nodeid for item in warm1]
    assert "suite/linksub/test_hidden.py::test_hidden" in nodeids1
    assert "suite/real/sub/test_hidden.py::test_hidden" in nodeids1
    (suite / "linksub").unlink()
    warm2, _ = collect_pytest_items_with_skips(["suite"], [], env=env)
    fresh_env = dict(env, PKCS11_CHECK_NO_COLLECTION_CACHE="1")
    fresh2, _ = collect_pytest_items_with_skips(["suite"], [], env=fresh_env)
    assert [item.nodeid for item in warm2] == [item.nodeid for item in fresh2]
    assert "suite/linksub/test_hidden.py::test_hidden" not in [item.nodeid for item in warm2]


def _x2_addopts_external_scene(tmp_path: Path) -> tuple[Path, Path]:
    suite = tmp_path / "suite"
    suite.mkdir()
    (suite / "test_top.py").write_text("def test_top(): pass\n", encoding="utf-8")
    external_dir = tmp_path / "real" / "sub"
    external_dir.mkdir(parents=True)
    external = external_dir / "test_hidden.py"
    external.write_text("def test_hidden(): pass\n", encoding="utf-8")
    return suite, external


@pytest.mark.parametrize("kind", ["file", "dir", "nodeid"], ids=["file", "dir", "nodeid"])
def test_x2_addopts_positional_target_rekeys_on_edit_and_removal(tmp_path: Path, kind: str) -> None:
    """X2-8: addopts positional targets key like explicit targets."""
    suite, external = _x2_addopts_external_scene(tmp_path)
    if kind == "file":
        token = str(external)
    elif kind == "dir":
        token = str(external.parent)
    else:
        token = f"{external}::test_hidden"
    # R23-4: quote the token: shlex would eat raw Windows backslashes.
    addopts = shlex.join([token])
    before = col._collection_inputs_digest([str(suite)], [], None, addopts)
    assert before is not None
    external.write_text("def test_hidden(): pass\n\ndef test_hidden2(): pass\n", encoding="utf-8")
    edited = col._collection_inputs_digest([str(suite)], [], None, addopts)
    assert edited is not None and edited != before
    external.unlink()
    removed = col._collection_inputs_digest([str(suite)], [], None, addopts)
    assert removed is not None and removed != edited and removed != before


def test_x2_addopts_external_target_removal_matches_fresh(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """X2-8 end-to-end: removing the addopts target errors warm and fresh."""
    cache_home = tmp_path / "cache-home"
    cache_home.mkdir()
    monkeypatch.setenv("XDG_CACHE_HOME", str(cache_home))
    monkeypatch.setenv("LOCALAPPDATA", str(cache_home))
    monkeypatch.delenv("PKCS11_CHECK_NO_COLLECTION_CACHE", raising=False)
    monkeypatch.chdir(tmp_path)
    _suite, external = _x2_addopts_external_scene(tmp_path)
    env = dict(os.environ)
    env["PYTEST_ADDOPTS"] = shlex.join([str(external)])
    warm1, _ = collect_pytest_items_with_skips(["suite"], [], env=env)
    assert any(item.nodeid.endswith("test_hidden.py::test_hidden") for item in warm1)
    external.unlink()
    with pytest.raises(ValueError):
        collect_pytest_items_with_skips(["suite"], [], env=env)
    fresh_env = dict(env, PKCS11_CHECK_NO_COLLECTION_CACHE="1")
    with pytest.raises(ValueError):
        collect_pytest_items_with_skips(["suite"], [], env=fresh_env)
