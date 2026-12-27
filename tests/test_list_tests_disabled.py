"""list-tests must agree with what `test` would actually run (GH #6).

The reporter asked whether list-tests excludes the disabled tests, having compared runs
with and without P11TEST_DISABLED_TESTS_FILE and seen the same count. It did not: the
command never built a P11TestConfig at all, so the whole config layer -- TOML and every
P11TEST_* variable, disabled_tests_file included -- applied to `test` and not to
`list-tests`. The command exists to build disabled-tests files, so listing node-ids that
are already disabled is the wrong default.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from pkcs11_check.cli import list_tests_cmd
from pkcs11_check.cli.app import app
from pkcs11_check.core.disabled_baseline import resolve_disabled_nodeids
from tests._plain_cli_runner import PlainCliRunner


def _baseline(tmp_path: Path, *nodeids: str) -> Path:
    path = tmp_path / "disabled-tests.txt"
    path.write_text("\n".join(nodeids) + "\n", encoding="utf-8")
    return path


def test_resolves_the_configured_baseline(tmp_path: Path) -> None:
    path = _baseline(tmp_path, "a.py::test_one", "b.py::test_two")

    nodeids, fingerprint = resolve_disabled_nodeids(disabled_tests_file=path)

    assert nodeids == {"a.py::test_one", "b.py::test_two"}
    assert fingerprint != "disabled-baseline:none"


def test_ignore_flag_disables_the_baseline(tmp_path: Path) -> None:
    path = _baseline(tmp_path, "a.py::test_one")

    nodeids, fingerprint = resolve_disabled_nodeids(disabled_tests_file=path, ignore=True)

    assert nodeids == set()
    assert fingerprint == "disabled-baseline:none"


def test_missing_baseline_file_is_an_error(tmp_path: Path) -> None:
    """A configured-but-absent baseline must fail loudly, never silently run everything."""
    with pytest.raises(FileNotFoundError):
        resolve_disabled_nodeids(disabled_tests_file=tmp_path / "nope.txt")


def test_list_tests_excludes_disabled_by_default(tmp_path: Path, monkeypatch) -> None:
    from pkcs11_check.cli import list_tests_cmd

    path = _baseline(tmp_path, "x/test_b.py::test_two")
    monkeypatch.setenv("P11TEST_DISABLED_TESTS_FILE", str(path))
    monkeypatch.setattr(
        list_tests_cmd,
        "collect_pytest_nodeids_with_files",
        lambda *a, **k: [
            ("x/test_a.py::test_one", "x/test_a.py"),
            ("x/test_b.py::test_two", "x/test_b.py"),
        ],
    )

    nodeids = list_tests_cmd.enumerate_nodeids(
        [],
        match=None,
        marker=None,
        category=None,
        skip_slow=False,
        only_slow=False,
        module=None,
        interface="auto",
        slot=0,
    )

    assert nodeids == ["x/test_a.py::test_one"], "disabled node-ids must not be listed"


def test_list_tests_can_include_disabled(tmp_path: Path, monkeypatch) -> None:
    from pkcs11_check.cli import list_tests_cmd

    path = _baseline(tmp_path, "x/test_b.py::test_two")
    monkeypatch.setenv("P11TEST_DISABLED_TESTS_FILE", str(path))
    monkeypatch.setattr(
        list_tests_cmd,
        "collect_pytest_nodeids_with_files",
        lambda *a, **k: [
            ("x/test_a.py::test_one", "x/test_a.py"),
            ("x/test_b.py::test_two", "x/test_b.py"),
        ],
    )

    nodeids = list_tests_cmd.enumerate_nodeids(
        [],
        match=None,
        marker=None,
        category=None,
        skip_slow=False,
        only_slow=False,
        module=None,
        interface="auto",
        slot=0,
        include_disabled=True,
    )

    assert nodeids == ["x/test_a.py::test_one", "x/test_b.py::test_two"]


def test_list_tests_baseline_path_dedups_duplicate_nodeids(tmp_path: Path, monkeypatch) -> None:
    """The baseline path keeps the sorted-and-de-duplicated contract (W4-L1).

    Duplicate collected pairs (overlapping targets) must collapse here just
    like on the include-disabled path; the docstring promises de-duplication
    for the whole command.
    """
    from pkcs11_check.cli import list_tests_cmd

    path = _baseline(tmp_path, "x/test_b.py::test_two")
    monkeypatch.setenv("P11TEST_DISABLED_TESTS_FILE", str(path))
    monkeypatch.setattr(
        list_tests_cmd,
        "collect_pytest_nodeids_with_files",
        lambda *a, **k: [
            ("x/test_a.py::test_one", "x/test_a.py"),
            ("x/test_a.py::test_one", "x/test_a.py"),
            ("x/test_b.py::test_two", "x/test_b.py"),
        ],
    )

    nodeids = list_tests_cmd.enumerate_nodeids(
        [],
        match=None,
        marker=None,
        category=None,
        skip_slow=False,
        only_slow=False,
        module=None,
        interface="auto",
        slot=0,
    )

    assert nodeids == ["x/test_a.py::test_one"]


def test_list_tests_matches_planner_for_same_selection(tmp_path: Path, monkeypatch) -> None:
    """S44 parity: listing excludes exactly what the planner deselects (W4-L2).

    Same collected identities, same baseline, no stale resume units: an
    exact-form entry and a src-form entry tail-matching an installed-layout
    item both disappear from the listing while the planner deselects the
    same two items and keeps the file scheduled.
    """
    from pkcs11_check.cli import list_tests_cmd
    from pkcs11_check.core.collection import CollectedPytestItem
    from pkcs11_check.core.test_selection import build_disabled_selection_plan

    inst_file = tmp_path / "inst" / "site-packages" / "pkcs11_check" / "testcases" / "test_par.py"
    inst = inst_file.as_posix()
    drop_tail = f"{inst}::test_drop_tail"
    drop_exact = f"{inst}::test_drop_exact"
    keep = f"{inst}::test_keep"
    entries = [
        "src/pkcs11_check/testcases/test_par.py::test_drop_tail",
        drop_exact,
    ]
    path = _baseline(tmp_path, *entries)
    monkeypatch.setenv("P11TEST_DISABLED_TESTS_FILE", str(path))
    monkeypatch.setattr(
        list_tests_cmd,
        "collect_pytest_nodeids_with_files",
        lambda *a, **k: [
            (drop_tail, inst),
            (drop_exact, inst),
            (keep, inst),
        ],
    )

    nodeids = list_tests_cmd.enumerate_nodeids(
        [],
        match=None,
        marker=None,
        category=None,
        skip_slow=False,
        only_slow=False,
        module=None,
        interface="auto",
        slot=0,
    )

    plan = build_disabled_selection_plan(
        units=[inst],
        disabled_nodeids=set(entries),
        baseline_fingerprint="fp-par",
        collected_items=[
            CollectedPytestItem(nodeid=drop_tail, file_path=inst, markers=[]),
            CollectedPytestItem(nodeid=drop_exact, file_path=inst, markers=[]),
            CollectedPytestItem(nodeid=keep, file_path=inst, markers=[]),
        ],
    )

    assert nodeids == [keep]
    assert plan.units == [inst]
    assert plan.deselect_by_file == {inst: {drop_tail, drop_exact}}
    assert plan.matched_items == 2


def test_the_settings_of_a_selection_read_the_toml_key(tmp_path: Path, monkeypatch) -> None:
    """The TOML key must work, not only the env var (four-layer config, GH #3/#6)."""
    from pkcs11_check.config_layers import load_selection_config

    (tmp_path / "pkcs11_check.toml").write_text(
        'disabled_tests_file = "from-toml.txt"\n', encoding="utf-8"
    )
    monkeypatch.chdir(tmp_path)
    monkeypatch.delenv("P11TEST_DISABLED_TESTS_FILE", raising=False)

    assert load_selection_config().disabled_tests_file == Path("from-toml.txt")


def test_list_tests_empty_baseline_lists_everything_live(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Live pair (a): a baseline with no entries filters nothing.

    Real collection + real baseline-file parse (tier-1 F6).
    """
    from pkcs11_check.cli import list_tests_cmd

    (tmp_path / "test_demo.py").write_text(
        "def test_keep():\n    assert True\ndef test_also():\n    assert True\n",
        encoding="utf-8",
    )
    baseline = tmp_path / "disabled-tests.txt"
    baseline.write_text("# no disabled tests yet\n", encoding="utf-8")
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("P11TEST_DISABLED_TESTS_FILE", str(baseline))

    assert list_tests_cmd.enumerate_nodeids(
        ["test_demo.py"],
        match=None,
        marker=None,
        category=None,
        skip_slow=False,
        only_slow=False,
        module=None,
        interface="auto",
        slot=0,
    ) == ["test_demo.py::test_also", "test_demo.py::test_keep"]


def test_list_tests_baseline_entry_excluded_live(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Live pair (b): a baseline entry is excluded from real collection."""
    from pkcs11_check.cli import list_tests_cmd

    (tmp_path / "test_demo.py").write_text(
        "def test_keep():\n    assert True\ndef test_drop():\n    assert True\n",
        encoding="utf-8",
    )
    baseline = tmp_path / "disabled-tests.txt"
    baseline.write_text("test_demo.py::test_drop\n", encoding="utf-8")
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("P11TEST_DISABLED_TESTS_FILE", str(baseline))

    assert list_tests_cmd.enumerate_nodeids(
        ["test_demo.py"],
        match=None,
        marker=None,
        category=None,
        skip_slow=False,
        only_slow=False,
        module=None,
        interface="auto",
        slot=0,
    ) == ["test_demo.py::test_keep"]


@pytest.mark.parametrize("audit", [[], ["--include-disabled"]], ids=["run-set", "audit"])
@pytest.mark.parametrize("source", ["toml", "environment"])
def test_list_tests_refuses_invalid_settings_before_collection(
    tmp_path: Path, monkeypatch, source: str, audit: list[str]
) -> None:
    monkeypatch.chdir(tmp_path)
    if source == "toml":
        (tmp_path / "pkcs11_check.toml").write_text('isolation = "banana"\n', encoding="utf-8")
    else:
        monkeypatch.setenv("P11TEST_ISOLATION", "banana")
    collected: list[object] = []
    monkeypatch.setattr(
        list_tests_cmd,
        "collect_pytest_nodeids_with_files",
        lambda *a, **k: collected.append(a) or [],
    )
    (tmp_path / "test_sample.py").write_text("def test_one():\n    pass\n", encoding="utf-8")
    result = PlainCliRunner().invoke(app, ["list-tests", *audit, "test_sample.py"])
    assert result.exit_code == 2, result.output
    assert result.stdout == ""
    assert not collected


def _unreadable(tmp_path: Path, how: str) -> Path:
    path = tmp_path / "disabled.txt"
    if how == "a folder":
        path.mkdir()
    else:
        path.write_text("test_a.py::test_b\n", encoding="utf-16")
    return path


@pytest.mark.parametrize("how", ["UTF-16", "a folder"])
def test_a_baseline_file_that_cannot_be_read_is_a_mistake_in_the_settings(
    tmp_path: Path, how: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Windows PowerShell 5.1 writes UTF-16 for ``list-tests ... > file``."""
    path = _unreadable(tmp_path, how)
    monkeypatch.setenv("P11TEST_DISABLED_TESTS_FILE", str(path))
    (tmp_path / "module.so").write_bytes(b"")
    monkeypatch.chdir(tmp_path)
    listed = PlainCliRunner().invoke(app, ["list-tests", "--match", "test_digest"])
    run = PlainCliRunner().invoke(app, ["test", "--module", "module.so", "--isolation", "file"])
    for result in (listed, run):
        text = " ".join(result.output.split())
        assert result.exit_code == 2, result.output
        assert "Traceback" not in text and "disabled" in text
        assert how in text or how == "a folder"
