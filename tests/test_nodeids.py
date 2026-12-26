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
    """Stub-data guard collection: shared collector and versioned fixture."""

    def test_collects_pinned_test_level_ids_zero_skips(self) -> None:
        from pkcs11_check.core.nodeids import STUB_RECIPE_VERSION, collect_guard_ids

        assert STUB_RECIPE_VERSION == 2
        repo_root = Path(__file__).resolve().parents[1]
        got = collect_guard_ids(repo_root=repo_root)
        assert len(got.test_level_ids) == 2566
        stateful = "testcases/test_stateful.py::"
        assert {nid for nid in got.ids if nid.startswith(stateful)} == {
            f"{stateful}test_generate_use_destroy_cycle",
            f"{stateful}test_object_count_consistency",
            f"{stateful}test_pkcs11_stateful",
            f"{stateful}test_stateful_session_random",
        }
        # One declaration, but five separately selectable profile/protocol inputs.
        info = "testcases/test_hkdf_data_kat.py::TestHKDFDataKAT::test_hkdf_info"
        assert {nid for nid in got.ids if nodeids.test_level(nid) == info} == {
            f"{info}[oasis-iv]",
            f"{info}[oasis-quic-iv]",
            f"{info}[ietf-tls13-iv]",
            f"{info}[ietf-quic-v1-iv]",
            f"{info}[ietf-quic-v2-iv]",
        }
        assert {
            nid
            for nid in got.ids
            if nid.startswith(
                (
                    "testcases/acvp/test_acvp_sha512_224.py::",
                    "testcases/acvp/test_acvp_sha512_256.py::",
                )
            )
        } == {
            f"testcases/acvp/test_acvp_sha512_{bits}.py::test_acvp_sha512_{bits}"
            f"[SHA2-512-{bits}-1.0-tc1]"
            for bits in (224, 256)
        }
        assert got.skips == ()
        # ACVP files census: every test module under testcases/acvp/ collects
        # at least one id under the stub (23 on this tree; the on-disk
        # cross-check below trips loudly if the subtree gains/loses a module).
        assert len(got.files_collected) == 24
        acvp_root = repo_root / "src" / "pkcs11_check" / "testcases" / "acvp"
        on_disk = frozenset(
            "testcases/acvp/" + path.relative_to(acvp_root).as_posix()
            for path in nodeids.files_without_collected_ids(set(), acvp_root)
        )
        assert got.files_collected == on_disk

    def test_stub_tree_is_deterministic_and_fileless(self, tmp_path: Path) -> None:
        from pkcs11_check.core.nodeids import build_stub_tree

        first = build_stub_tree(tmp_path / "a", stub_revision=1)
        second = build_stub_tree(tmp_path / "b", stub_revision=1)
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
            build_stub_tree,
            test_level,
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
        assert test_level(items[0].nodeid) == f"{head}::test_empty"
        # Spelling tolerance is by normalization, never raw-string matching:
        assert test_level("a.py::test_x[NOTSET]") == "a.py::test_x"
        assert test_level("a.py::test_x[]") == "a.py::test_x"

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
        assert len(default.test_level_ids) == 2566
        assert default.skips == ()
        assert len(default.files_collected) == 24


# --- 0.3.8 Task 2 slice 1: literal target transport ---


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ("-s", "./-s"),
        ("@evil.txt", "./@evil.txt"),
        ("@/tmp/evil.txt", "./@/tmp/evil.txt"),
        ("--report-log=x", "./--report-log=x"),
        ("-s::test_x", "./-s::test_x"),
        ("::test_x", "::test_x"),
        ("a.py::test_t", "a.py::test_t"),
        ("a/b.py", "a/b.py"),
        ("/abs/path.py::t", "/abs/path.py::t"),
    ],
)
def test_literal_pytest_target_prefixes_option_looking(raw: str, expected: str) -> None:
    """Targets starting with `-`/`@` ride as literal `./`-paths."""
    from pkcs11_check.core.nodeids import literal_pytest_target

    assert literal_pytest_target(raw) == expected


def _pair(nodeid: str, file: Path) -> tuple[str, str]:
    return (nodeid, str(file))


def test_repair_healthy_unique_pass_through(tmp_path: Path) -> None:
    """Healthy distinct ids pass byte-identical (compat)."""
    from pkcs11_check.core.nodeids import repair_or_refuse_nodeids

    left = tmp_path / "left_pkg" / "test_demo.py"
    right = tmp_path / "right_pkg" / "test_demo.py"
    for target in (left, right):
        target.parent.mkdir(parents=True)
        target.write_text("def test_case(): pass\n", encoding="utf-8")
    pairs = [
        _pair("left_pkg/test_demo.py::test_case", left),
        _pair("right_pkg/test_demo.py::test_case", right),
    ]
    assert repair_or_refuse_nodeids(pairs, [str(tmp_path)]) == [
        "left_pkg/test_demo.py::test_case",
        "right_pkg/test_demo.py::test_case",
    ]


def test_repair_single_file_empty_head_target_spelling(tmp_path: Path) -> None:
    """Single file target: empty head repairs to the target's own spelling.

    Tier-2 #4: basename repair loses the owner for same-tail pairs.
    """
    from pkcs11_check.core.nodeids import repair_or_refuse_nodeids

    target = tmp_path / "test_demo.py"
    target.write_text("def test_case(): pass\n", encoding="utf-8")
    # Canonical forward-slash form: repair normalizes heads, so a raw
    # str(target) expectation breaks on Windows (tier-2 R4).
    assert repair_or_refuse_nodeids([_pair("::test_case", target)], [str(target)]) == [
        f"{target.as_posix()}::test_case"
    ]


def test_repair_single_file_absolute_head_target_spelling(tmp_path: Path) -> None:
    """Single file target: absolute heads (any platform) repair to target spelling."""
    from pkcs11_check.core.nodeids import repair_or_refuse_nodeids

    target = tmp_path / "test_demo.py"
    target.write_text("def test_case(): pass\n", encoding="utf-8")
    pairs = [
        _pair(f"{target}::test_case", target),
        _pair("C:/work/test_demo.py::test_case", target),
        _pair("//server/share/test_demo.py::test_case", target),
    ]
    assert repair_or_refuse_nodeids(pairs, [str(target)]) == [f"{target.as_posix()}::test_case"] * 3


def test_repair_multi_file_empty_head_refuses(tmp_path: Path) -> None:
    """Multi-FILE targets: empty heads refuse, no fan-out (admission)."""
    from pkcs11_check.core.nodeids import AmbiguousCollectionError, repair_or_refuse_nodeids

    left = tmp_path / "left_pkg" / "test_demo.py"
    right = tmp_path / "right_pkg" / "test_demo.py"
    for target in (left, right):
        target.parent.mkdir(parents=True)
        target.write_text("def test_case(): pass\n", encoding="utf-8")
    with pytest.raises(AmbiguousCollectionError, match="::test_case"):
        repair_or_refuse_nodeids(
            [_pair("::test_case", left), _pair("::test_case", right)],
            [str(left), str(right)],
        )


def test_repair_same_id_distinct_files_refuses_with_owners(tmp_path: Path) -> None:
    """Same healthy id from two proven files refuses naming both owners."""
    from pkcs11_check.core.nodeids import AmbiguousCollectionError, repair_or_refuse_nodeids

    left = tmp_path / "left_pkg" / "test_demo.py"
    right = tmp_path / "right_pkg" / "test_demo.py"
    for target in (left, right):
        target.parent.mkdir(parents=True)
        target.write_text("def test_case(): pass\n", encoding="utf-8")
    with pytest.raises(AmbiguousCollectionError) as excinfo:
        repair_or_refuse_nodeids(
            [
                _pair("test_demo.py::test_case", left),
                _pair("test_demo.py::test_case", right),
            ],
            [str(left), str(right)],
        )
    assert str(left) in str(excinfo.value)
    assert str(right) in str(excinfo.value)


def test_repair_dir_pair_same_tail_refuses_with_owners(tmp_path: Path) -> None:
    """A#3 dir-pair: relative repair still collides, refuse with owners."""
    from pkcs11_check.core.nodeids import AmbiguousCollectionError, repair_or_refuse_nodeids

    left = tmp_path / "left_pkg" / "test_demo.py"
    right = tmp_path / "right_pkg" / "test_demo.py"
    for target in (left, right):
        target.parent.mkdir(parents=True)
        target.write_text("def test_case(): pass\n", encoding="utf-8")
    with pytest.raises(AmbiguousCollectionError) as excinfo:
        repair_or_refuse_nodeids(
            [_pair("::test_case", left), _pair("::test_case", right)],
            [str(tmp_path / "left_pkg"), str(tmp_path / "right_pkg")],
        )
    assert str(left) in str(excinfo.value)
    assert str(right) in str(excinfo.value)


def test_repair_single_dir_fan_out_emits_relative(tmp_path: Path) -> None:
    """Single dir target: degraded ids repair relative to the dir (unique)."""
    from pkcs11_check.core.nodeids import repair_or_refuse_nodeids

    top = tmp_path / "test_search.py"
    nested = tmp_path / "x509" / "test_search.py"
    nested.parent.mkdir()
    for target in (top, nested):
        target.write_text("def test_case(): pass\n", encoding="utf-8")
    assert repair_or_refuse_nodeids(
        [_pair("::test_case", top), _pair("::test_case", nested)],
        [str(tmp_path)],
    ) == ["test_search.py::test_case", "x509/test_search.py::test_case"]


def test_repair_same_file_dupes_pass_through(tmp_path: Path) -> None:
    """Repeats from one file (healthy or repaired) pass untouched."""
    from pkcs11_check.core.nodeids import repair_or_refuse_nodeids

    target = tmp_path / "test_demo.py"
    target.write_text("def test_case(): pass\n", encoding="utf-8")
    pairs = [_pair("::test_case", target), _pair("::test_case", target)]
    assert repair_or_refuse_nodeids(pairs, [str(target)]) == [
        f"{target.as_posix()}::test_case",
        f"{target.as_posix()}::test_case",
    ]


def test_repair_empty_pairs_yield_empty() -> None:
    """Proved-zero flows through as an empty list (no refusal)."""
    from pkcs11_check.core.nodeids import repair_or_refuse_nodeids

    assert repair_or_refuse_nodeids([], ["whatever"]) == []


def test_repair_dotdot_head_passes_through(tmp_path: Path) -> None:
    """`../` heads carry identity and pass (not in the Task-0 enumeration)."""
    from pkcs11_check.core.nodeids import repair_or_refuse_nodeids

    target = tmp_path / "test_demo.py"
    target.write_text("def test_case(): pass\n", encoding="utf-8")
    assert repair_or_refuse_nodeids(
        [_pair("../other/test_demo.py::test_case", target)], [str(tmp_path)]
    ) == ["../other/test_demo.py::test_case"]


def test_repair_unowned_file_falls_back_to_basename(tmp_path: Path) -> None:
    """A proven file outside every target repairs to its own basename."""
    from pkcs11_check.core.nodeids import repair_or_refuse_nodeids

    target = tmp_path / "test_demo.py"
    target.write_text("def test_case(): pass\n", encoding="utf-8")
    elsewhere = tmp_path / "elsewhere"
    elsewhere.mkdir()
    assert repair_or_refuse_nodeids([_pair("::test_case", target)], [str(elsewhere)]) == [
        "test_demo.py::test_case"
    ]


def test_repair_overlap_prefers_shallowest_root(tmp_path: Path) -> None:
    """Overlapping dir targets: the shallowest owning root spells the id."""
    from pkcs11_check.core.nodeids import repair_or_refuse_nodeids

    nested = tmp_path / "pkg" / "sub" / "t.py"
    nested.parent.mkdir(parents=True)
    nested.write_text("def test_case(): pass\n", encoding="utf-8")
    assert repair_or_refuse_nodeids(
        [_pair("::test_case", nested)],
        [str(tmp_path / "pkg"), str(tmp_path / "pkg" / "sub")],
    ) == ["sub/t.py::test_case"]


def test_repair_file_selection_repairs_target_spelling(tmp_path: Path) -> None:
    """A `file.py::test` target repairs like its file's own spelling."""
    from pkcs11_check.core.nodeids import repair_or_refuse_nodeids

    target = tmp_path / "test_demo.py"
    target.write_text("def test_case(): pass\n", encoding="utf-8")
    assert repair_or_refuse_nodeids([_pair("::test_case", target)], [f"{target}::test_case"]) == [
        f"{target.as_posix()}::test_case"
    ]


def test_literal_pytest_target_defeats_at_expansion_live(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Live: real pytest treats the `./@`-spelling as a path, not a file.

    A response file carrying an invalid option would fail as
    "unrecognized option" if expanded; as a literal path it fails as
    file-not-found (tier-1 F1 transport proof).
    """
    import subprocess
    import sys

    from pkcs11_check.core.nodeids import literal_pytest_target

    rsp = tmp_path / "evil.rsp"
    rsp.write_text("--evil-opt-xyz\n", encoding="utf-8")
    monkeypatch.chdir(tmp_path)
    target = literal_pytest_target("@evil.rsp")
    assert target == "./@evil.rsp"
    completed = subprocess.run(
        [
            sys.executable,
            "-m",
            "pytest",
            target,
            "--collect-only",
            "-q",
            "-o",
            "addopts=",
            "-p",
            "no:cacheprovider",
        ],
        check=False,
        capture_output=True,
        text=True,
        encoding="utf-8",
    )
    assert completed.returncode == 4
    assert "not found" in completed.stderr
    assert "unrecognized" not in completed.stderr


def test_repair_different_selectors_same_head_refuses(tmp_path: Path) -> None:
    """Same head from two files refuses even with distinct full ids.

    Full-id keying would pass `t.py::a` (left) + `t.py::b` (right);
    the owner index keys BY HEAD and would raise post-execution, so
    the trigger binds head ownership (tier-1 F4).
    """
    from pkcs11_check.core.nodeids import (
        AmbiguousCollectionError,
        repair_or_refuse_nodeids,
    )

    left = tmp_path / "left_pkg" / "test_demo.py"
    right = tmp_path / "right_pkg" / "test_demo.py"
    for target in (left, right):
        target.parent.mkdir(parents=True)
        target.write_text("def test_case(): pass\n", encoding="utf-8")
    with pytest.raises(AmbiguousCollectionError) as excinfo:
        repair_or_refuse_nodeids(
            [
                ("test_demo.py::test_a", str(left)),
                ("test_demo.py::test_b", str(right)),
            ],
            [str(left), str(right)],
        )
    assert str(left) in str(excinfo.value)
    assert str(right) in str(excinfo.value)


def test_repair_same_head_same_file_passes(tmp_path: Path) -> None:
    """Same head + same file (distinct tests) is healthy, passes through."""
    from pkcs11_check.core.nodeids import repair_or_refuse_nodeids

    target = tmp_path / "test_demo.py"
    target.write_text("def test_case(): pass\n", encoding="utf-8")
    pairs = [
        ("test_demo.py::test_a", str(target)),
        ("test_demo.py::test_b", str(target)),
    ]
    assert repair_or_refuse_nodeids(pairs, [str(target)]) == [
        "test_demo.py::test_a",
        "test_demo.py::test_b",
    ]


def _same_tail_pair(tmp_path: Path) -> tuple[Path, Path]:
    top = tmp_path / "test_search.py"
    top.write_text("def test_case(): pass\n", encoding="utf-8")
    nested = tmp_path / "x509" / "test_search.py"
    nested.parent.mkdir(parents=True, exist_ok=True)
    nested.write_text("def test_case(): pass\n", encoding="utf-8")
    return top, nested


def test_repair_single_file_uses_target_spelling(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Tier-2 #4: single-file repair keeps the target's file spelling.

    A basename repair loses the owner for same-tail pairs (the repaired
    id then disables the peer file). Absolute targets repair absolute;
    relative targets repair relative to the invocation spelling.
    """
    from pkcs11_check.core.nodeids import repair_or_refuse_nodeids

    top, nested = _same_tail_pair(tmp_path)
    assert repair_or_refuse_nodeids([_pair("::test_case", nested)], [str(nested)]) == [
        f"{nested.as_posix()}::test_case"
    ]
    monkeypatch.chdir(tmp_path)
    assert repair_or_refuse_nodeids([_pair("::test_case", nested)], ["x509/test_search.py"]) == [
        "x509/test_search.py::test_case"
    ]


def test_literal_at_dir_target_collects(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Tier-2 N2: a relative `@`-dir target collects through the literal form."""
    import subprocess
    import sys

    from pkcs11_check.core.nodeids import literal_pytest_target

    at_dir = tmp_path / "@"
    at_dir.mkdir()
    (at_dir / "test_a.py").write_text("def test_ok(): pass\n", encoding="utf-8")
    monkeypatch.chdir(tmp_path)
    literal = literal_pytest_target("@/test_a.py")
    assert literal == "./@/test_a.py"
    proc = subprocess.run(
        [sys.executable, "-m", "pytest", "--collect-only", "-q", literal],
        cwd=tmp_path,
        capture_output=True,
        text=True,
        encoding="utf-8",
        timeout=120,
    )
    assert proc.returncode == 0, proc.stderr
    assert "test_ok" in proc.stdout


def test_repair_bracketed_ancestor_takes_typed_refusal(tmp_path: Path) -> None:
    """Tier-2 R2: repaired ids under bracketed ancestors refuse typed.

    pytest's selector parser partitions `[` before `::`, so an id whose
    file part contains a bracket is unusable as a target. Repair refuses
    typed instead of emitting it (Task-0 A#2: admit iff parseable).
    """
    from _pytest.main import resolve_collection_argument

    from pkcs11_check.core.nodeids import (
        AmbiguousCollectionError,
        repair_or_refuse_nodeids,
    )

    target = tmp_path / "[br]" / "test_demo.py"
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text("def test_case(): pass\n", encoding="utf-8")
    would_be = f"{target}::test_case"
    with pytest.raises(pytest.UsageError, match=r"path cannot contain \[\]"):
        resolve_collection_argument(tmp_path, would_be, 0)
    with pytest.raises(AmbiguousCollectionError, match="bracketed ancestor"):
        repair_or_refuse_nodeids(
            [_pair("::test_case", target)], [str(target)], require_parseable=True
        )


def test_repair_bracketed_ancestor_count_path_keeps_counting(tmp_path: Path) -> None:
    """Tier-2 R3: counters never re-parse, so they keep bracketed repairs.

    Without require_parseable (the count path), a repaired bracketed id
    is returned, not refused -- the count stays provable.
    """
    from pkcs11_check.core.nodeids import repair_or_refuse_nodeids

    target = tmp_path / "[br]" / "test_demo.py"
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text("def test_case(): pass\n", encoding="utf-8")
    assert repair_or_refuse_nodeids([_pair("::test_case", target)], [str(target)]) == [
        f"{target.as_posix()}::test_case"
    ]


def test_repair_healthy_bracketed_head_passes_through(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Tier-2 R3: healthy ids pass byte-identical even when bracketed.

    The parseability refusal covers repaired heads only; a healthy
    bracketed id (still usable as a literal disabled-baseline entry)
    is untouched even with require_parseable=True.
    """
    from pkcs11_check.core.nodeids import repair_or_refuse_nodeids

    target = tmp_path / "proj[v2]" / "pkg" / "test_x.py"
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text("def test_a(): pass\n", encoding="utf-8")
    monkeypatch.chdir(tmp_path)
    healthy = "proj[v2]/pkg/test_x.py::test_a"
    assert repair_or_refuse_nodeids(
        [(healthy, str(target))],
        ["proj[v2]/pkg/test_x.py"],
        require_parseable=True,
    ) == [healthy]


def test_repair_fan_out_bracketed_root_refuses(tmp_path: Path) -> None:
    """Tier-2 R3: fan-out repairs under bracketed roots refuse typed too."""
    from pkcs11_check.core.nodeids import (
        AmbiguousCollectionError,
        repair_or_refuse_nodeids,
    )

    demo = tmp_path / "[br]" / "test_demo.py"
    demo.parent.mkdir(parents=True, exist_ok=True)
    demo.write_text("def test_case(): pass\n", encoding="utf-8")
    with pytest.raises(AmbiguousCollectionError, match="bracketed ancestor"):
        repair_or_refuse_nodeids(
            [_pair("::test_case", demo)], [str(tmp_path)], require_parseable=True
        )


def test_repair_fan_out_changed_healthy_head_refuses(tmp_path: Path) -> None:
    """Tier-2 R4: fan-out that ADDS a bracket to a healthy head refuses.

    Root-prefixing can rewrite a healthy bracket-free head into a
    bracketed one (target root above pytest's rootdir); the guard
    compares heads, not input degraded-ness, so the rewrite refuses
    typed under the listing configuration. The live route (a bracketed
    cwd serving as pytest's rootdir) is pinned end-to-end at the CLI
    (test_command_bracketed_cwd_skew_refuses_with_empty_stdout).
    """
    from _pytest.main import resolve_collection_argument

    from pkcs11_check.core.nodeids import (
        AmbiguousCollectionError,
        repair_or_refuse_nodeids,
    )

    brass = tmp_path / "review[2]" / "test_ok.py"
    brass.parent.mkdir(parents=True, exist_ok=True)
    brass.write_text("def test_ok(): pass\n", encoding="utf-8")
    other = tmp_path / "other.py"
    other.write_text("def test_other(): pass\n", encoding="utf-8")
    would_be = "review[2]/test_ok.py::test_ok"
    with pytest.raises(pytest.UsageError, match=r"path cannot contain \[\]"):
        resolve_collection_argument(tmp_path, would_be, 0)
    pairs = [("test_ok.py::test_ok", str(brass)), ("::test_other", str(other))]
    with pytest.raises(AmbiguousCollectionError, match="bracketed ancestor"):
        repair_or_refuse_nodeids(pairs, [str(tmp_path)], require_parseable=True)


def test_repaired_nested_id_disables_owner_not_peer(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Tier-2 #4: a repaired nested id round-trips to its true owner.

    The degraded x509 id, repaired, must match the x509 file (via the
    root-relative/CWD branches) and miss the top-level peer -- both at
    the entry matcher and in the planner.
    """
    from pkcs11_check.core.collection import CollectedPytestItem
    from pkcs11_check.core.nodeids import repair_or_refuse_nodeids
    from pkcs11_check.core.test_selection import (
        _disabled_entry_matches_file,
        build_disabled_selection_plan,
    )

    top, nested = _same_tail_pair(tmp_path)
    monkeypatch.chdir(tmp_path)
    tail = "TestSearch::test_case"
    other = "TestSearch::test_other"
    (entry,) = repair_or_refuse_nodeids([(f"::{tail}", str(nested))], [str(nested)])
    assert _disabled_entry_matches_file(entry, str(top), tail) is False
    assert _disabled_entry_matches_file(entry, str(nested), tail) is True
    items = [
        CollectedPytestItem(nodeid=f"test_search.py::{tail}", file_path=str(top), markers=[]),
        CollectedPytestItem(
            nodeid=f"x509/test_search.py::{tail}", file_path=str(nested), markers=[]
        ),
        CollectedPytestItem(
            nodeid=f"x509/test_search.py::{other}", file_path=str(nested), markers=[]
        ),
    ]
    plan = build_disabled_selection_plan(
        units=[str(top), str(nested)],
        disabled_nodeids={entry},
        baseline_fingerprint="tier2-4",
        collected_items=items,
    )
    assert plan.units == [str(top), str(nested)]
    assert str(nested) in plan.deselect_by_file
    assert str(top) not in plan.deselect_by_file
    assert plan.matched_items == 1
