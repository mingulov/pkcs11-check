"""Unit tests for pytest node-id normalization (core/nodeids.py)."""

from __future__ import annotations

from pathlib import Path
from types import SimpleNamespace

import pytest

from pkcs11_check.core import nodeids
from pkcs11_check.core.nodeids import item_nodeid, normalize_nodeid


def test_posix_nodeid_unchanged() -> None:
    nid = "src/pkcs11_check/testcases/test_x.py::TestC::test_m[rsa-2048]"
    assert normalize_nodeid(nid) == nid


def test_windows_separators_converted() -> None:
    win = r"src\pkcs11_check\testcases\test_x.py::TestC::test_m[rsa-2048]"
    assert normalize_nodeid(win) == "src/pkcs11_check/testcases/test_x.py::TestC::test_m[rsa-2048]"


def test_only_path_portion_touched() -> None:
    # A backslash inside a parametrization id (after ::) must NOT be rewritten.
    nid = r"a\b.py::test_p[weird\id]"
    assert normalize_nodeid(nid) == r"a/b.py::test_p[weird\id]"


def test_no_separator_at_all() -> None:
    assert normalize_nodeid("test_x.py") == "test_x.py"
    assert normalize_nodeid("") == ""


def test_item_nodeid_passes_through_a_normal_nodeid() -> None:
    item = SimpleNamespace(nodeid=r"a\b.py::test_m", path=Path("/elsewhere/b.py"))
    # A usable path is present, so the item's own path must NOT override it.
    assert item_nodeid(item) == "a/b.py::test_m"


def test_item_nodeid_restores_a_path_pytest_dropped() -> None:
    """The cross-drive case: pytest emits "::test_m" with no file at all.

    rootdir is the common ancestor of the CWD and the args; two Windows paths on different
    drives have none, and pytest then yields an EMPTY path portion (measured on 9.1.1).
    Left alone, every same-named test in different files collapses onto one node-id.
    """
    item = SimpleNamespace(nodeid="::test_m", path=Path("/tmp/x/test_demo.py"))
    assert item_nodeid(item) == "/tmp/x/test_demo.py::test_m"


def test_item_nodeid_keeps_parametrization_when_restoring() -> None:
    item = SimpleNamespace(nodeid="::test_m[rsa-2048]", path=Path("/tmp/x/test_demo.py"))
    assert item_nodeid(item) == "/tmp/x/test_demo.py::test_m[rsa-2048]"


def test_item_nodeid_without_a_path_attribute_is_left_alone() -> None:
    # Nothing to restore from; degrading loudly beats inventing a path.
    item = SimpleNamespace(nodeid="::test_m", path=None)
    assert item_nodeid(item) == "::test_m"


def test_item_nodeid_does_not_touch_a_bare_file_nodeid() -> None:
    # A collector node (no "::") is a file, not a test; it must pass through untouched.
    item = SimpleNamespace(nodeid="test_x.py", path=Path("/tmp/test_x.py"))
    assert item_nodeid(item) == "test_x.py"


def test_testcases_tail_unifies_layouts() -> None:
    want = "testcases/test_a.py::TestB::test_c[p1]"
    assert nodeids.testcases_tail("src/pkcs11_check/testcases/test_a.py::TestB::test_c[p1]") == want
    assert (
        nodeids.testcases_tail(
            "/venv/lib/python3.13/site-packages/pkcs11_check/testcases/test_a.py::TestB::test_c[p1]"
        )
        == want
    )


def test_testcases_tail_normalizes_windows_separators() -> None:
    assert (
        nodeids.testcases_tail("src\\pkcs11_check\\testcases\\test_a.py::TestB::test_c")
        == "testcases/test_a.py::TestB::test_c"
    )


def test_testcases_tail_leaves_foreign_ids_alone() -> None:
    assert nodeids.testcases_tail("tests/test_x.py::test_y") == "tests/test_x.py::test_y"
    assert nodeids.testcases_tail("::test_m") == "::test_m"
    assert nodeids.testcases_tail("test_x.py") == "test_x.py"


def test_testcases_tail_matches_full_segments_only() -> None:
    # "contestcases/" contains "testcases/" as a substring but is not the
    # segment; the pkcs11_check/testcases pair anchors the cut.
    assert nodeids.testcases_tail("contestcases/x.py::t") == "contestcases/x.py::t"
    assert (
        nodeids.testcases_tail("ws/pkcs11-check-testcases/src/pkcs11_check/testcases/a.py::t")
        == "testcases/a.py::t"
    )
    # A real outer dir named testcases must not win over the pair.
    assert (
        nodeids.testcases_tail(
            "home/me/testcases/pkcs11-check/src/pkcs11_check/testcases/a.py::T::t[x]"
        )
        == "testcases/a.py::T::t[x]"
    )
    # No pair anywhere: fall back to the first testcases segment.
    assert nodeids.testcases_tail("home/me/testcases/a.py::t") == "testcases/a.py::t"


def test_files_without_collected_ids(tmp_path: Path) -> None:
    root = tmp_path / "testcases"
    root.mkdir()
    (root / "test_a.py").write_text("x = 1\n", encoding="utf-8")
    (root / "test_b.py").write_text("x = 1\n", encoding="utf-8")
    (root / "helper.py").write_text("x = 1\n", encoding="utf-8")
    collected = {"testcases/test_a.py::T::t[p]", "testcases/test_a.py::T::t2"}
    assert nodeids.files_without_collected_ids(collected, root) == [root / "test_b.py"]
    assert nodeids.files_without_collected_ids(set(), root) == [
        root / "test_a.py",
        root / "test_b.py",
    ]


def test_files_without_collected_ids_covers_star_test_py(tmp_path: Path) -> None:
    # pytest's default python_files includes *_test.py (verified: a temp
    # zz_probe_test.py collected 1/1 under repo config).
    root = tmp_path / "testcases"
    root.mkdir()
    (root / "foo_test.py").write_text("x = 1\n", encoding="utf-8")
    (root / "test_b_test.py").write_text("x = 1\n", encoding="utf-8")
    assert nodeids.files_without_collected_ids(set(), root) == [
        root / "foo_test.py",
        root / "test_b_test.py",
    ]


class TestGuardCollector:
    """Stub-data guard collection: shared collector + stub recipe v1 (0.3.5)."""

    @pytest.mark.timeout(300)
    def test_collects_2423_test_level_ids_zero_skips(self, tmp_path: Path) -> None:
        from pkcs11_check.core.nodeids import STUB_RECIPE_VERSION, collect_guard_ids

        assert STUB_RECIPE_VERSION == 1
        repo_root = Path(__file__).resolve().parents[1]
        got = collect_guard_ids(repo_root=repo_root)
        assert len(got.test_level_ids) == 2423
        assert got.skips == ()
        # ACVP files census: every test module under testcases/acvp/ collects
        # at least one id under the stub (21 on this tree; the on-disk
        # cross-check below trips loudly if the subtree gains/loses a module).
        assert len(got.files_collected) == 21
        acvp_root = repo_root / "src" / "pkcs11_check" / "testcases" / "acvp"
        on_disk = frozenset(
            "testcases/acvp/" + path.relative_to(acvp_root).as_posix()
            for path in nodeids.files_without_collected_ids(set(), acvp_root)
        )
        assert got.files_collected == on_disk

    def test_stub_tree_is_deterministic_and_fileless(self, tmp_path: Path) -> None:
        from pkcs11_check.core.nodeids import build_stub_tree

        first = build_stub_tree(tmp_path / "a")
        second = build_stub_tree(tmp_path / "b")
        assert first == tmp_path / "a"
        assert second == tmp_path / "b"
        expected = frozenset({Path("acvp"), Path("acvp/gen-val"), Path("acvp/gen-val/json-files")})
        for root in (first, second):
            entries = frozenset(p.relative_to(root) for p in root.rglob("*"))
            assert entries == expected
            assert all((root / entry).is_dir() for entry in entries)

    def test_empty_parametrize_contributes_one_item(self, tmp_path: Path) -> None:
        from pkcs11_check.core.collection import collect_pytest_items_with_skips
        from pkcs11_check.core.nodeids import (
            _guard_collection_args,
            _guard_collection_env,
            _test_level,
            build_stub_tree,
        )

        module = tmp_path / "test_empty_param.py"
        module.write_text(
            "import pytest\n\n\n@pytest.mark.parametrize('x', [])\ndef test_empty(x):\n    pass\n",
            encoding="utf-8",
        )
        stub = build_stub_tree(tmp_path / "stub")
        items, skips = collect_pytest_items_with_skips(
            [str(module)], _guard_collection_args(), env=_guard_collection_env(stub)
        )
        assert len(items) == 1
        assert skips == []
        head, _, _ = items[0].nodeid.partition("::")
        assert _test_level(items[0].nodeid) == f"{head}::test_empty"
        # Spelling tolerance is by normalization, never raw-string matching:
        assert _test_level("a.py::test_x[NOTSET]") == "a.py::test_x"
        assert _test_level("a.py::test_x[]") == "a.py::test_x"

    def test_level_matches_guard_rule(self) -> None:
        import importlib.util

        from pkcs11_check.core.nodeids import _test_level as nodeids_rule

        spec = importlib.util.spec_from_file_location(
            "guard_stability",
            Path(__file__).resolve().parent / "test_node_id_stability.py",
        )
        assert spec is not None and spec.loader is not None
        guard = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(guard)
        samples = [
            "testcases/a.py::TestC::test_m[rsa-2048]",
            "testcases/dir[x]/test_demo.py::test_one",
            "testcases/dir[x]/test_demo.py::test_two[p1]",
            "testcases/a.py",
            "testcases/dir[x]/a.py",
            "a.py::t",
        ]
        for sample in samples:
            assert nodeids_rule(sample) == guard._test_level(sample)

    @pytest.mark.timeout(300)
    def test_collection_hermetic_to_ambient_selection_and_autoload(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from pkcs11_check.core.nodeids import collect_guard_ids

        repo_root = Path(__file__).resolve().parents[1]
        # Poison every ambient input the collector pins: if any leaks into
        # the child, collection errors or the acceptance pins below fail.
        monkeypatch.setenv("PYTEST_ADDOPTS", "-k definitely_no_such_test_zzz")
        monkeypatch.setenv("PKCS11_CHECK_SELECTION_MANIFEST", str(tmp_path / "nope.json"))
        monkeypatch.setenv("PKCS11_CHECK_DESELECT_FILE", str(tmp_path / "nope.txt"))
        monkeypatch.setenv("PYTEST_PLUGINS", "no_such_plugin_xyz")
        monkeypatch.setenv("PKCS11_CHECK_DATA_DIR", str(tmp_path / "ambient"))
        monkeypatch.setenv("PYTEST_DISABLE_PLUGIN_AUTOLOAD", "1")
        autoload_off = collect_guard_ids(repo_root=repo_root)
        monkeypatch.delenv("PYTEST_DISABLE_PLUGIN_AUTOLOAD")
        default = collect_guard_ids(repo_root=repo_root)
        assert autoload_off == default
        assert len(default.test_level_ids) == 2423
        assert default.skips == ()
        assert len(default.files_collected) == 21
