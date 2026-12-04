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


def _write_module(tmp_path: Path, name: str, body: str) -> Path:
    path = tmp_path / name
    path.write_text(body, encoding="utf-8")
    return path


def test_ast_ids_mirror_pytest_naming_rules(tmp_path: Path) -> None:
    # Verified against real pytest --collect-only: prefix match (testprefix
    # counts), __init__ classes skipped, __test__ = False honored,
    # non-Test classes and helpers excluded.
    src = _write_module(
        tmp_path,
        "test_nm.py",
        "def test_underscore(): pass\n"
        "def testprefix(): pass\n"
        "def helper_not_test(): pass\n"
        "class TestA:\n"
        "    def test_meth(self): pass\n"
        "    def testmeth(self): pass\n"
        "    def helper(self): pass\n"
        "class TestB:\n"
        "    def __init__(self): pass\n"
        "    def test_skipped_cls(self): pass\n"
        "class NotTest:\n"
        "    def test_not_class(self): pass\n"
        "class TestC:\n"
        "    __test__ = False\n"
        "    def test_no(self): pass\n",
    )
    assert sorted(nodeids.ast_test_ids(src, "testcases/test_nm.py")) == [
        "testcases/test_nm.py::TestA::test_meth",
        "testcases/test_nm.py::TestA::testmeth",
        "testcases/test_nm.py::test_underscore",
        "testcases/test_nm.py::testprefix",
    ]


def test_ast_ids_cover_nested_classes_and_async(tmp_path: Path) -> None:
    src = _write_module(
        tmp_path,
        "test_n.py",
        "class TestOuter:\n"
        "    class TestInner:\n"
        "        def test_deep(self): pass\n"
        "    async def test_async_meth(self): pass\n"
        "async def test_async_func(): pass\n",
    )
    assert sorted(nodeids.ast_test_ids(src, "testcases/test_n.py")) == [
        "testcases/test_n.py::TestOuter::TestInner::test_deep",
        "testcases/test_n.py::TestOuter::test_async_meth",
        "testcases/test_n.py::test_async_func",
    ]


def test_ast_ids_include_inherited_nested_classes(tmp_path: Path) -> None:
    # Attribute inheritance makes Base.Inner visible as Sub.Inner
    # (verified collected); the mirror gathers nested classes
    # transitively, unioning with lexical ones (phantoms over misses).
    src = _write_module(
        tmp_path,
        "test_hn.py",
        "class Base:\n"
        "    class TestInner:\n"
        "        def test_deep(self): pass\n"
        "class TestSub(Base):\n"
        "    def test_own(self): pass\n",
    )
    assert sorted(nodeids.ast_test_ids(src, "testcases/test_hn.py")) == [
        "testcases/test_hn.py::TestSub::TestInner::test_deep",
        "testcases/test_hn.py::TestSub::test_own",
    ]


def test_ast_ids_shared_base_emits_both_prefixes(tmp_path: Path) -> None:
    # Two subclasses sharing a base with a nested Test*: both prefixes
    # emit (a node-keyed visited-set would drop the second silently).
    src = _write_module(
        tmp_path,
        "test_sh.py",
        "class Base:\n"
        "    class TestInner:\n"
        "        def test_deep(self): pass\n"
        "class TestA(Base):\n"
        "    pass\n"
        "class TestB(Base):\n"
        "    pass\n",
    )
    assert sorted(nodeids.ast_test_ids(src, "testcases/test_sh.py")) == [
        "testcases/test_sh.py::TestA::TestInner::test_deep",
        "testcases/test_sh.py::TestB::TestInner::test_deep",
    ]


def test_ast_ids_del_falls_back_to_base(tmp_path: Path) -> None:
    # `def; del` removes just the shadowing def: the base version shows
    # through (verified collected). Only an opt-out kills inherited names.
    src = _write_module(
        tmp_path,
        "test_fb.py",
        "class Base:\n"
        "    def test_x(self): pass\n"
        "    class TestInner2:\n"
        "        def test_deep(self): pass\n"
        "class TestSub(Base):\n"
        "    def test_x(self): pass\n"
        "    del test_x\n"
        "    class TestInner2:\n"
        "        def test_shadow(self): pass\n"
        "    del TestInner2\n",
    )
    assert sorted(nodeids.ast_test_ids(src, "testcases/test_fb.py")) == [
        "testcases/test_fb.py::TestSub::TestInner2::test_deep",
        "testcases/test_fb.py::TestSub::test_x",
    ]


def test_ast_ids_inherited_nested_respects_opt_out(tmp_path: Path) -> None:
    src = _write_module(
        tmp_path,
        "test_hno.py",
        "class Base:\n"
        "    class TestInner:\n"
        "        def test_deep(self): pass\n"
        "class TestSub(Base):\n"
        "    TestInner.__test__ = False\n",
    )
    assert nodeids.ast_test_ids(src, "testcases/test_hno.py") == []


def test_ast_ids_skip_nested_under_plain_parent(tmp_path: Path) -> None:
    # pytest does not collect nested classes under a non-Test parent
    # (verified: zero collected); the mirror matches.
    src = _write_module(
        tmp_path,
        "test_np.py",
        "class Outer:\n    class TestInner:\n        def test_deep(self): pass\n",
    )
    assert nodeids.ast_test_ids(src, "testcases/test_np.py") == []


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


def test_ast_ids_honor_extended_opt_outs(tmp_path: Path) -> None:
    src = _write_module(
        tmp_path,
        "test_o.py",
        "def test_attr_opt(): pass\n"
        "test_attr_opt.__test__ = False\n"
        "def test_del(): pass\n"
        "del test_del\n"
        "class TestP:\n"
        "    @property\n"
        "    def test_prop(self): pass\n"
        "class TestA:\n"
        "    __test__: bool = False\n"
        "    def test_no(self): pass\n"
        "class Base:\n"
        "    def test_inherited(self): pass\n"
        "class TestSub(Base):\n"
        "    def test_own(self): pass\n"
        "class TestD:\n"
        "    def test_gone(self): pass\n"
        "    del test_gone\n"
        "    def test_stays(self): pass\n"
        "class TestGone:\n"
        "    def test_x(self): pass\n"
        "del TestGone\n"
        "class TestOpt:\n"
        "    def test_y(self): pass\n"
        "TestOpt.__test__ = False\n",
    )
    assert sorted(nodeids.ast_test_ids(src, "testcases/test_o.py")) == [
        "testcases/test_o.py::TestD::test_stays",
        "testcases/test_o.py::TestSub::test_inherited",
        "testcases/test_o.py::TestSub::test_own",
    ]


def test_ast_ids_module_flag_off_empties(tmp_path: Path) -> None:
    src = _write_module(tmp_path, "test_m.py", "__test__ = False\ndef test_x(): pass\n")
    assert nodeids.ast_test_ids(src, "testcases/test_m.py") == []


def test_ast_ids_descend_conditional_defs(tmp_path: Path) -> None:
    src = _write_module(
        tmp_path,
        "test_c.py",
        "import sys\n"
        "from typing import TYPE_CHECKING\n"
        "if sys.version_info >= (3, 11):\n"
        "    def test_gated(self): pass\n"
        "if TYPE_CHECKING:\n"
        "    def test_typing_only(): pass\n"
        "if False:\n"
        "    def test_dead(): pass\n"
        "try:\n"
        "    import vector_data\n"
        "except ImportError:\n"
        "    def test_fallback(): pass\n",
    )
    assert sorted(nodeids.ast_test_ids(src, "testcases/test_c.py")) == [
        "testcases/test_c.py::test_fallback",
        "testcases/test_c.py::test_gated",
    ]


def test_ast_ids_setter_idiom_only(tmp_path: Path) -> None:
    # Stacked @<same-name>.setter rebinds to a property (excluded); a
    # foreign @other.setter may return the plain function (collected).
    # Both verified against real --collect-only.
    src = _write_module(
        tmp_path,
        "test_s.py",
        "class TestP2:\n"
        "    @property\n"
        "    def test_stacked(self): pass\n"
        "    @test_stacked.setter\n"
        "    def test_stacked(self): pass\n"
        "class TestS:\n"
        "    @_deco.setter\n"
        "    def test_foreign_setter(self): pass\n",
    )
    assert nodeids.ast_test_ids(src, "testcases/test_s.py") == [
        "testcases/test_s.py::TestS::test_foreign_setter"
    ]


def test_ast_ids_descend_loops_with_match(tmp_path: Path) -> None:
    # pytest collects defs inside for/while/with/match (verified).
    src = _write_module(
        tmp_path,
        "test_l.py",
        "for _ in range(1):\n"
        "    def test_looped(): pass\n"
        "while False:\n"
        "    def test_while(): pass\n"
        "with open('x'):\n"
        "    def test_withed(): pass\n"
        "match 1:\n"
        "    case 1:\n"
        "        def test_matched(): pass\n"
        "    case _:\n"
        "        def test_default(): pass\n",
    )
    assert sorted(nodeids.ast_test_ids(src, "testcases/test_l.py")) == [
        "testcases/test_l.py::test_default",
        "testcases/test_l.py::test_looped",
        "testcases/test_l.py::test_matched",
        "testcases/test_l.py::test_withed",
    ]


def test_ast_ids_last_class_def_wins(tmp_path: Path) -> None:
    src = _write_module(
        tmp_path,
        "test_r.py",
        "class Base:\n"
        "    def test_first(self): pass\n"
        "class Base:\n"
        "    def test_second(self): pass\n"
        "class TestSub(Base):\n"
        "    pass\n",
    )
    assert nodeids.ast_test_ids(src, "testcases/test_r.py") == [
        "testcases/test_r.py::TestSub::test_second"
    ]


def test_bare_file_idiom_violations(tmp_path: Path) -> None:
    clean = _write_module(
        tmp_path,
        "test_clean.py",
        "import helper\n"
        "CONSTANT = 1\n"
        "def test_x(): pass\n"
        "class TestC:\n"
        "    def test_y(self): pass\n",
    )
    assert nodeids.bare_file_idiom_violations(clean) == []
    dirty = _write_module(
        tmp_path,
        "test_dirty.py",
        "from elsewhere import test_imported\n"
        "test_alias = test_imported\n"
        "__test__ = True\n"
        "class TestX(ExternalBase):\n"
        "    def test_y(self): pass\n"
        "if (test_walrus := make()):\n"
        "    pass\n",
    )
    violations = nodeids.bare_file_idiom_violations(dirty)
    assert len(violations) == 5, violations
    assert any("test-named import `test_imported`" in v for v in violations)
    assert any("test-named assignment `test_alias`" in v for v in violations)
    assert any("non-False `__test__`" in v for v in violations)
    assert any("unresolved base `ExternalBase`" in v for v in violations)
    assert any("walrus binding `test_walrus`" in v for v in violations)


def test_bare_file_idiom_flags_smuggled_bindings(tmp_path: Path) -> None:
    # for/with/match bindings are module-global; a callable smuggled
    # through one collects (verified) yet the mirror cannot see it.
    # Fresh except-as names are deleted at block end (verified):
    # silent; shadowing ones destroy the test binding (pinned in the
    # shadowing-binds test).
    src = _write_module(
        tmp_path,
        "test_smug.py",
        "for test_smuggled in [make()]:\n"
        "    pass\n"
        "with open_ctx() as test_withed:\n"
        "    pass\n"
        "match value:\n"
        "    case [test_captured, *test_rest]:\n"
        "        pass\n"
        "    case {'k': test_mapped, **test_map_rest}:\n"
        "        pass\n"
        "try:\n"
        "    pass\n"
        "except ValueError as test_exc:\n"
        "    pass\n"
        "def test_x(): pass\n",
    )
    violations = nodeids.bare_file_idiom_violations(src)
    assert any("loop binding `test_smuggled`" in v for v in violations), violations
    assert any("with binding `test_withed`" in v for v in violations), violations
    assert any("match capture `test_captured`" in v for v in violations), violations
    assert any("match capture `test_rest`" in v for v in violations), violations
    assert any("match capture `test_mapped`" in v for v in violations), violations
    assert any("match capture `test_map_rest`" in v for v in violations), violations
    assert not any("test_exc" in v for v in violations), violations


def test_bare_file_idiom_unresolved_test_flag_messages(tmp_path: Path) -> None:
    # Value-unknowable `__test__` positions get value-neutral messages;
    # only a plain `__test__ = <non-False>` claims non-False.
    src = _write_module(
        tmp_path,
        "test_uf.py",
        "for __test__ in [True]:\n"
        "    pass\n"
        "with ctx() as __test__:\n"
        "    pass\n"
        "match value:\n"
        "    case __test__:\n"
        "        pass\n"
        "(__test__, plain) = (True, 1)\n"
        "def test_x(): pass\n",
    )
    violations = nodeids.bare_file_idiom_violations(src)
    assert any("unresolved `__test__` loop binding" in v for v in violations), violations
    assert any("unresolved `__test__` with binding" in v for v in violations), violations
    assert any("unresolved `__test__` match capture" in v for v in violations), violations
    assert any("unresolved `__test__` flag (destructured)" in v for v in violations), violations
    assert not any("non-False" in v for v in violations), violations


def test_bare_file_idiom_flags_attribute_attach(tmp_path: Path) -> None:
    # TestC.test_x = func collects (verified); the mirror has no def to
    # see, so the lint must flag it. Bare attribute annotations bind
    # nothing (silent); `= False` stays silent (mirrored opt-out).
    src = _write_module(
        tmp_path,
        "test_att.py",
        "class TestC:\n"
        "    def test_x(self): pass\n"
        "TestC.test_attached = TestC.test_x\n"
        "(plain, TestD.test_nested_tup) = (1, TestC.test_x)\n"
        "TestC.test_bare_ann: int\n"
        "TestC.__test__ = True\n"
        "class TestE:\n"
        "    def test_y(self): pass\n"
        "TestE.__test__ = False\n",
    )
    violations = nodeids.bare_file_idiom_violations(src)
    assert len(violations) == 3, violations
    assert any("attribute assignment `test_attached`" in v for v in violations), violations
    assert any("attribute assignment `test_nested_tup`" in v for v in violations), violations
    assert any("non-False `__test__`" in v for v in violations), violations
    assert not any("test_bare_ann" in v for v in violations), violations
    # The = False opt-out adds no violation of its own.
    assert sum("non-False" in v for v in violations) == 1, violations


def test_bare_file_idiom_smuggled_bindings_full_rule(tmp_path: Path) -> None:
    # Attribute targets and __test__ in loop/with/match positions flag
    # like their Assign-branch counterparts (all verified collecting).
    src = _write_module(
        tmp_path,
        "test_smb2.py",
        "class TestC:\n"
        "    def test_x(self): pass\n"
        "for TestC.test_looped in [TestC.test_x]:\n"
        "    pass\n"
        "with ctx() as TestC.test_withed:\n"
        "    pass\n"
        "for __test__ in [True]:\n"
        "    pass\n"
        "match value:\n"
        "    case __test__:\n"
        "        pass\n"
        "def test_y(): pass\n",
    )
    violations = nodeids.bare_file_idiom_violations(src)
    assert any("loop attribute binding `test_looped`" in v for v in violations), violations
    assert any("with attribute binding `test_withed`" in v for v in violations), violations
    assert any("unresolved `__test__` loop binding" in v for v in violations), violations
    assert any("unresolved `__test__` match capture" in v for v in violations), violations


def test_bare_file_idiom_flags_del_test_flag(tmp_path: Path) -> None:
    # `del __test__` after `= False` re-enables collection (verified
    # and mirrored); the lint still bans the shape as defense-in-depth.
    # Plain `del test_x` stays silent (mirrored).
    src = _write_module(
        tmp_path,
        "test_delf.py",
        "__test__ = False\n"
        "del __test__\n"
        "def test_a(): pass\n"
        "del test_a\n"
        "def test_b(): pass\n"
        "del (test_b, plain)\n"
        "def test_c(): pass\n",
    )
    violations = nodeids.bare_file_idiom_violations(src)
    assert violations == ["line 2: deleted `__test__` flag"], violations


def test_bare_file_idiom_flags_global_smuggle(tmp_path: Path) -> None:
    # global + import-time call binds a module global the mirror cannot
    # see (verified collecting). Module-level `global` binds nothing:
    # silent. nonlocal can never reach module scope: silent.
    src = _write_module(
        tmp_path,
        "test_glb.py",
        "def _setup():\n"
        "    global test_smuggled\n"
        "    def test_smuggled(): pass\n"
        "_setup()\n"
        "def test_x(): pass\n",
    )
    violations = nodeids.bare_file_idiom_violations(src)
    assert any("global declaration `test_smuggled`" in v for v in violations), violations
    src2 = _write_module(
        tmp_path,
        "test_glb2.py",
        "global test_pointless\n"
        "def outer():\n"
        "    test_n = 1\n"
        "    def inner():\n"
        "        nonlocal test_n\n"
        "def test_x(): pass\n",
    )
    assert nodeids.bare_file_idiom_violations(src2) == []


def test_bare_file_idiom_ignores_bare_annotation(tmp_path: Path) -> None:
    # `test_x: int` binds nothing (verified pytest-invisible).
    src = _write_module(tmp_path, "test_ann2.py", "test_count: int\ndef test_x(): pass\n")
    assert nodeids.bare_file_idiom_violations(src) == []


def test_bare_file_idiom_ignores_function_locals(tmp_path: Path) -> None:
    # Locals are invisible to pytest (verified: only test_real collects).
    src = _write_module(
        tmp_path,
        "test_loc.py",
        "def test_real():\n"
        "    test_passed = True\n"
        "    if (test_tmp := compute()):\n"
        "        pass\n"
        "    return test_passed\n",
    )
    assert nodeids.bare_file_idiom_violations(src) == []


def test_ast_ids_del_handling_is_order_aware(tmp_path: Path) -> None:
    # def;del;def includes (pytest collects the redefinition);
    # def;del excludes. Unconditional `del` subtraction would miss the
    # redefinition silently.
    src = _write_module(
        tmp_path,
        "test_ord.py",
        "def test_redef(): pass\n"
        "del test_redef\n"
        "def test_redef(): pass\n"
        "def test_gone(): pass\n"
        "del test_gone\n"
        "class TestC:\n"
        "    def test_m_redef(self): pass\n"
        "    del test_m_redef\n"
        "    def test_m_redef(self): pass\n",
    )
    assert sorted(nodeids.ast_test_ids(src, "testcases/test_ord.py")) == [
        "testcases/test_ord.py::TestC::test_m_redef",
        "testcases/test_ord.py::test_redef",
    ]


def test_ast_ids_opt_out_then_redef_includes(tmp_path: Path) -> None:
    # The opt-out targeted the old function object; the redefinition is
    # a new object and pytest collects it.
    src = _write_module(
        tmp_path,
        "test_oo.py",
        "def test_x(): pass\ntest_x.__test__ = False\ndef test_x(): pass\n",
    )
    assert nodeids.ast_test_ids(src, "testcases/test_oo.py") == ["testcases/test_oo.py::test_x"]


def test_bare_file_idiom_extended_shapes(tmp_path: Path) -> None:
    dirty = _write_module(
        tmp_path,
        "test_dirty2.py",
        "from helper_mod import *\n"
        "(test_unpack_a, test_unpack_b) = (f1, f2)\n"
        "Helper.__test__ = True\n"
        "def helper(cb: (test_via_ann := real) = None): pass\n"
        "class Base:\n"
        "    def test_b(self): pass\n"
        "class Outer:\n"
        "    class Base:\n"
        "        def test_nested(self): pass\n"
        "    class TestSub(Base):\n"
        "        pass\n",
    )
    violations = nodeids.bare_file_idiom_violations(dirty)
    assert any("star import" in v for v in violations), violations
    assert any("`test_unpack_a`" in v for v in violations), violations
    assert any("`test_unpack_b`" in v for v in violations), violations
    assert any("non-False `__test__`" in v for v in violations), violations
    assert any("walrus binding `test_via_ann`" in v for v in violations), violations
    assert any("ambiguous base `Base`" in v for v in violations), violations


def test_bare_file_idiom_honors_future_annotations(tmp_path: Path) -> None:
    # PEP 563: annotations are strings, so the walrus never evaluates.
    src = _write_module(
        tmp_path,
        "test_fut.py",
        "from __future__ import annotations\n"
        "def helper(cb: (test_via_ann := real) = None): pass\n"
        "def test_x(): pass\n",
    )
    assert nodeids.bare_file_idiom_violations(src) == []


def test_bare_file_idiom_flags_class_alias(tmp_path: Path) -> None:
    # TestAlias = TestReal collects as a full class (verified); the
    # mirror cannot resolve aliases, so the lint must flag them.
    src = _write_module(
        tmp_path,
        "test_al.py",
        "class TestReal:\n"
        "    def test_x(self): pass\n"
        "TestAlias = TestReal\n"
        "if (TestWalrus := TestReal):\n"
        "    pass\n",
    )
    violations = nodeids.bare_file_idiom_violations(src)
    assert any("`TestAlias`" in v for v in violations), violations
    assert any("`TestWalrus`" in v for v in violations), violations


def test_bare_file_idiom_flags_test_walrus_flag(tmp_path: Path) -> None:
    src = _write_module(
        tmp_path, "test_wf.py", "if (__test__ := False):\n    pass\ndef test_x(): pass\n"
    )
    violations = nodeids.bare_file_idiom_violations(src)
    assert any("`__test__` walrus flag" in v for v in violations), violations


def test_bare_file_idiom_arg_annotations(tmp_path: Path) -> None:
    src = _write_module(
        tmp_path,
        "test_ann.py",
        "def helper(\n"
        "    po: (test_po := int) = 0,\n"
        "    /,\n"
        "    *va: (test_va := int),\n"
        "    ko: (test_ko := int) = 0,\n"
        "    **kw: (test_kw := int),\n"
        "): pass\n"
        "def test_x(): pass\n",
    )
    violations = nodeids.bare_file_idiom_violations(src)
    assert any("`test_po`" in v for v in violations), violations
    assert any("`test_va`" in v for v in violations), violations
    assert any("`test_ko`" in v for v in violations), violations
    assert any("`test_kw`" in v for v in violations), violations


def test_bare_file_idiom_function_local_base_unresolved(tmp_path: Path) -> None:
    # A base defined only inside a function is unresolvable at module
    # level (NameError at runtime): flagged, not silently skipped.
    src = _write_module(
        tmp_path,
        "test_flb.py",
        "def make():\n"
        "    class LocalBase:\n"
        "        pass\n"
        "    return LocalBase\n"
        "class TestSub(LocalBase):\n"
        "    def test_x(self): pass\n",
    )
    violations = nodeids.bare_file_idiom_violations(src)
    assert any("unresolved base `LocalBase`" in v for v in violations), violations


def test_bare_file_idiom_ignores_function_local_classes(tmp_path: Path) -> None:
    # Function-local classes are invisible to base resolution: neither a
    # base hit nor an ambiguity trip.
    src = _write_module(
        tmp_path,
        "test_fl.py",
        "def make():\n"
        "    class Base:\n"
        "        pass\n"
        "    return Base\n"
        "class Base:\n"
        "    def test_b(self): pass\n"
        "class TestSub(Base):\n"
        "    def test_x(self): pass\n",
    )
    assert nodeids.bare_file_idiom_violations(src) == []


def test_ast_ids_tuple_del_and_annassign_optout(tmp_path: Path) -> None:
    src = _write_module(
        tmp_path,
        "test_td.py",
        "def test_a(): pass\n"
        "def test_b(): pass\n"
        "del (test_a, test_b)\n"
        "def test_c(): pass\n"
        "test_c.__test__: bool = False\n"
        "def test_d(): pass\n",
    )
    assert nodeids.ast_test_ids(src, "testcases/test_td.py") == ["testcases/test_td.py::test_d"]


def test_bare_file_idiom_walrus_positions(tmp_path: Path) -> None:
    # Every walrus position that binds in the enclosing scope flags;
    # each was verified to smuggle a collected test live.
    src = _write_module(
        tmp_path,
        "test_wp.py",
        "from __future__ import annotations\n"
        "def deco(fn):\n"
        "    return fn\n"
        "class TestC:\n"
        "    if (test_cls_body := make()):\n"
        "        pass\n"
        "    @deco((test_deco := 1))\n"
        "    def helper(self, a=(test_dflt := 2), *r, **k):\n"
        "        pass\n"
        "    async def ahelper(self, a=[(test_cpr := 3) for _ in range(1)]):\n"
        "        pass\n"
        "    cb = lambda q=(test_lam := 4): q\n"
        "def test_x(): pass\n",
    )
    violations = nodeids.bare_file_idiom_violations(src)
    for name in ("test_cls_body", "test_deco", "test_dflt", "test_cpr", "test_lam"):
        assert any(f"`{name}`" in v for v in violations), (name, violations)


def test_bare_file_idiom_helper_base_silent(tmp_path: Path) -> None:
    # A helper chain nothing inherits toward a Test* stays silent;
    # only Test*-reachable external bases flag.
    src = _write_module(
        tmp_path,
        "test_hb.py",
        "import enum\n"
        "class Kind(enum.Enum):\n"
        "    A = 1\n"
        "class TestC:\n"
        "    def test_x(self): pass\n",
    )
    assert nodeids.bare_file_idiom_violations(src) == []
    src2 = _write_module(
        tmp_path,
        "test_hb2.py",
        "import enum\n"
        "class Kind(enum.Enum):\n"
        "    A = 1\n"
        "class TestC(Kind):\n"
        "    def test_x(self): pass\n",
    )
    violations = nodeids.bare_file_idiom_violations(src2)
    assert any("dynamic base" in v for v in violations), violations


def test_bare_file_idiom_dynamic_installation(tmp_path: Path) -> None:
    src = _write_module(
        tmp_path,
        "test_dyn.py",
        "class TestC:\n"
        "    def test_x(self): pass\n"
        "setattr(TestC, 'test_added', TestC.test_x)\n"
        "setattr(TestC, name, TestC.test_x)\n"
        "setattr(exc, '_private_marker', True)\n"
        "exec('test_e = 1')\n"
        "globals()['test_g'] = TestC.test_x\n"
        "globals()[key] = TestC.test_x\n"
        "globals()['count'] = 0\n"
        "def _setup():\n"
        "    setattr(TestC, 'test_fbody', TestC.test_x)\n"
        "    setattr(exc2, '_private2', True)\n"
        "    globals()['test_fbg'] = TestC.test_x\n"
        "    def inner():\n"
        "        locals()['test_local'] = 1\n",
    )
    violations = nodeids.bare_file_idiom_violations(src)
    assert sum("dynamic installation call `setattr`" in v for v in violations) == 3, violations
    assert sum("dynamic installation call `exec`" in v for v in violations) == 1, violations
    assert sum("namespace write via `globals`" in v for v in violations) == 3, violations
    assert not any("_private" in v or "'count'" in v or "test_local" in v for v in violations)


def test_bare_file_idiom_dotted_test_flag(tmp_path: Path) -> None:
    # Dotted `X.y.__test__ = False` is invisible to the flag mirror
    # (simple names only), so the lint flags it; simple `X.__test__ =
    # False` stays silent (mirrored).
    src = _write_module(
        tmp_path,
        "test_dot.py",
        "Holder.item.__test__ = False\nPlain.__test__ = False\ndef test_x(): pass\n",
    )
    violations = nodeids.bare_file_idiom_violations(src)
    assert violations == ["line 1: dotted `__test__` flag (mirror sees simple names only)"], (
        violations
    )


def test_ast_ids_del_init_reenables(tmp_path: Path) -> None:
    # `del __init__` after the def removes it (verified collected);
    # the mirror consults liveness like every other consumer.
    src = _write_module(
        tmp_path,
        "test_di.py",
        "class TestC:\n"
        "    def __init__(self): pass\n"
        "    def test_x(self): pass\n"
        "    del __init__\n",
    )
    assert nodeids.ast_test_ids(src, "testcases/test_di.py") == [
        "testcases/test_di.py::TestC::test_x"
    ]


def test_bare_file_idiom_del_init_attribute(tmp_path: Path) -> None:
    # `del X.__init__` re-enables collection of X (verified) and the
    # mirror only sees same-scope dels: always flag (binding scope and
    # function bodies alike).
    src = _write_module(
        tmp_path,
        "test_deli.py",
        "class TestC:\n"
        "    def __init__(self): pass\n"
        "    def test_x(self): pass\n"
        "del TestC.__init__\n"
        "def _setup():\n"
        "    del TestC.__init__\n",
    )
    violations = nodeids.bare_file_idiom_violations(src)
    hits = [
        v
        for v in violations
        if "re-enables collection" in v or "attribute deletion `__init__`" in v
    ]
    assert len(hits) == 2, violations


def test_bare_file_idiom_setattr_init_flags(tmp_path: Path) -> None:
    src = _write_module(
        tmp_path,
        "test_sai.py",
        "class TestC:\n"
        "    def test_x(self): pass\n"
        "delattr(TestC, '__init__')\n"
        "def test_y(): pass\n",
    )
    violations = nodeids.bare_file_idiom_violations(src)
    assert any("dynamic installation call `delattr`" in v for v in violations), violations


def test_bare_file_idiom_funcbody_for_with_attributes(tmp_path: Path) -> None:
    # Attribute targets in function-body loops/contexts flag (STORE_ATTR
    # executes on call); plain locals stay silent.
    src = _write_module(
        tmp_path,
        "test_fbfw.py",
        "class TestC:\n"
        "    def test_x(self): pass\n"
        "def _setup():\n"
        "    for TestC.test_looped in [TestC.test_x]:\n"
        "        pass\n"
        "    with ctx() as TestC.test_withed:\n"
        "        pass\n"
        "    for test_local in [1]:\n"
        "        pass\n",
    )
    violations = nodeids.bare_file_idiom_violations(src)
    assert any("loop binding" in v and "test_looped" in v for v in violations), violations
    assert any("with binding" in v and "test_withed" in v for v in violations), violations
    assert not any("test_local" in v for v in violations), violations


def test_bare_file_idiom_funcbody_attribute_rule(tmp_path: Path) -> None:
    # Function-body attribute writes/deletes flag (phantom-loud if the
    # function never runs); self.-rooted Instance writes stay silent.
    src = _write_module(
        tmp_path,
        "test_fba.py",
        "class TestC:\n"
        "    def test_x(self): pass\n"
        "    def test_gone(self): pass\n"
        "def _setup():\n"
        "    TestC.test_added = TestC.test_x\n"
        "    TestC.test_aug += 1\n"
        "    del TestC.test_gone\n"
        "    TestC.__test__ = True\n"
        "    self_ish = TestC\n"
        "    self_ish.test_alias = TestC.test_x\n"
        "    def method(self):\n"
        "        self.test_instance = 1\n",
    )
    violations = nodeids.bare_file_idiom_violations(src)
    assert any("attribute assignment `test_added`" in v for v in violations), violations
    assert any("attribute assignment `test_aug`" in v for v in violations), violations
    assert any("attribute deletion `test_gone`" in v for v in violations), violations
    assert any("`__test__`" in v for v in violations), violations
    assert any("attribute assignment `test_alias`" in v for v in violations), violations
    assert not any("test_instance" in v for v in violations), violations


def test_bare_file_idiom_augassign_test_flag(tmp_path: Path) -> None:
    # `__test__ += 1` re-enables (`False + 1` is truthy, verified) with
    # an unknowable value: always flag, value-neutral message.
    src = _write_module(
        tmp_path, "test_aug.py", "__test__ = False\n__test__ += 1\ndef test_x(): pass\n"
    )
    violations = nodeids.bare_file_idiom_violations(src)
    assert violations == ["line 2: unresolved `__test__` flag (augmented)"], violations


def test_bare_file_idiom_dunder_installation(tmp_path: Path) -> None:
    # Instance-bound 2-arg form takes the name at args[0], unbound 3-arg
    # at args[1]; short calls are dead. (Plain-class 2-arg
    # `C.__setattr__` is TypeError-dead -- the slot wrapper is unbound --
    # but flags identically since the live instance-bound shape shares
    # its syntax; loud-safe.) 1-arg `__delattr__` is the live
    # instance-bound form (verified re-enabling collection).
    src = _write_module(
        tmp_path,
        "test_dun.py",
        "class TestC:\n"
        "    def test_x(self): pass\n"
        "inst.__setattr__('test_bound', TestC.test_x)\n"
        "type.__setattr__(TestC, 'test_unbound', TestC.test_x)\n"
        "inst.__setattr__('count')\n"
        "mod.__delattr__('test_gone')\n"
        "def test_y(): pass\n",
    )
    violations = nodeids.bare_file_idiom_violations(src)
    assert sum("dynamic installation call `__setattr__`" in v for v in violations) == 2, violations
    assert sum("dynamic installation call `__delattr__`" in v for v in violations) == 1, violations


def test_bare_file_idiom_dunder_index_positions(tmp_path: Path) -> None:
    # A test-constant at a NON-name position must stay silent: this pins
    # the arity-to-index mapping (a swapped index would flag these).
    src = _write_module(
        tmp_path,
        "test_dun2.py",
        "class TestC:\n"
        "    def test_x(self): pass\n"
        "inst.__setattr__('count', test_value_fn)\n"
        "type.__setattr__('test_decoy_obj', 'count', f)\n"
        "def test_y(): pass\n",
    )
    assert nodeids.bare_file_idiom_violations(src) == []


def test_bare_file_idiom_class_init_rebind(tmp_path: Path) -> None:
    # `__init__ = object.__init__` in a class body re-enables
    # collection (verified) while the mirror sees def/del only: flag.
    # Module-level rebinds are meaningless to pytest: silent.
    src = _write_module(
        tmp_path,
        "test_rb.py",
        "class TestC:\n"
        "    def __init__(self): pass\n"
        "    def test_x(self): pass\n"
        "    __init__ = object.__init__\n"
        "__init__ = object.__init__\n"
        "def test_y(): pass\n",
    )
    violations = nodeids.bare_file_idiom_violations(src)
    assert violations == ["line 4: `__init__` rebind (mirror sees def/del only)"], violations


def test_bare_file_idiom_namespace_dunder_calls(tmp_path: Path) -> None:
    # `globals().__setitem__('test_x', f)` is the method-call spelling
    # of a namespace write (verified collecting); plain-dict receivers
    # stay silent. `__delitem__` mirrors the delete arms (test, dunder,
    # and dynamic all flag -- a test-named delete destroys a statically
    # present test).
    src = _write_module(
        tmp_path,
        "test_nsd.py",
        "globals().__setitem__('test_via_dunder', make())\n"
        "globals().__delitem__('__test__')\n"
        "d = {}\n"
        "d.__setitem__('test_local', make())\n"
        "globals().__setitem__('count', 0)\n"
        "def _setup():\n"
        "    globals().__setitem__('test_fbody', make())\n"
        "def test_x(): pass\n",
    )
    violations = nodeids.bare_file_idiom_violations(src)
    assert len(violations) == 3, violations
    assert sum("namespace write" in v for v in violations) == 2, violations
    assert sum("deleted `__test__` flag" in v for v in violations) == 1, violations
    assert not any("test_local" in v or "count" in v for v in violations), violations


def test_bare_file_idiom_unbound_dunder_calls(tmp_path: Path) -> None:
    # Unbound `dict.__setitem__(ns, key, value)` takes the key at
    # args[1] (verified collecting); `vars(m)` receivers count
    # (writable for modules); starred args defeat arity gates
    # (`globals(*[]) is globals()`, verified).
    src = _write_module(
        tmp_path,
        "test_dun3.py",
        "import builtins\n"
        "d = {}\n"
        "d.__setitem__('test_plain', make())\n"
        "dict.__setitem__(globals(), 'test_unbound', make())\n"
        "vars(mod).__setitem__('test_varsmod', make())\n"
        "globals().__setitem__(*pair)\n"
        "setattr(*triple)\n"
        "dict.__delitem__(globals(), '__test__')\n"
        "def test_x(): pass\n",
    )
    violations = nodeids.bare_file_idiom_violations(src)
    assert sum("namespace write" in v for v in violations) == 3, violations
    assert sum("deleted `__test__` flag" in v for v in violations) == 1, violations
    assert sum("dynamic installation call `setattr`" in v for v in violations) == 1, violations
    assert not any("test_plain" in v for v in violations), violations


def test_bare_file_idiom_flag_values(tmp_path: Path) -> None:
    # Truthy constants claim collection ("non-False"); anything not
    # statically falsy is unknowable ("unresolved"); falsy constants
    # are mirrored exactly (pytest honors truthiness -- verified) and
    # stay silent.
    src = _write_module(
        tmp_path,
        "test_fv.py",
        "__test__ = True\n__test__ = flag\n__test__ = 0\nC.__test__ = []\ndef test_x(): pass\n",
    )
    violations = nodeids.bare_file_idiom_violations(src)
    assert sum("non-False `__test__` flag" in v for v in violations) == 1, violations
    assert sum("unresolved `__test__` flag (not statically falsy)" in v for v in violations) == 1, (
        violations
    )


def test_ast_ids_unrelated_attr_ops_preserve_optout(tmp_path: Path) -> None:
    # Non-flag attribute writes/dels must not wipe an opt-out (only
    # `__test__` events touch flag state).
    src = _write_module(
        tmp_path,
        "test_oo2.py",
        "class TestC:\n"
        "    def test_x(self): pass\n"
        "TestC.__test__ = False\n"
        "TestC.marker = 1\n"
        "del TestC.marker\n",
    )
    assert nodeids.ast_test_ids(src, "testcases/test_oo2.py") == []


def test_bare_file_idiom_mirror_honors_falsy_flag(tmp_path: Path) -> None:
    src = _write_module(
        tmp_path,
        "test_ff.py",
        "class TestC:\n    __test__ = 0\n    def test_x(self): pass\n",
    )
    assert nodeids.ast_test_ids(src, "testcases/test_ff.py") == []


def test_ast_ids_flag_events_are_order_aware(tmp_path: Path) -> None:
    # Last event wins (all three verified against live collection):
    # False→True and False→del re-enable; True→False opts out.
    reenable = _write_module(
        tmp_path,
        "test_re.py",
        "class TestC:\n    __test__ = False\n    __test__ = True\n    def test_x(self): pass\n",
    )
    assert nodeids.ast_test_ids(reenable, "testcases/test_re.py") == [
        "testcases/test_re.py::TestC::test_x"
    ]
    optout = _write_module(
        tmp_path,
        "test_ro.py",
        "class TestC:\n    __test__ = True\n    __test__ = False\n    def test_x(self): pass\n",
    )
    assert nodeids.ast_test_ids(optout, "testcases/test_ro.py") == []
    undelete = _write_module(
        tmp_path,
        "test_ru.py",
        "class TestC:\n    __test__ = False\n    del __test__\n    def test_x(self): pass\n",
    )
    assert nodeids.ast_test_ids(undelete, "testcases/test_ru.py") == [
        "testcases/test_ru.py::TestC::test_x"
    ]


def test_ast_ids_attribute_flag_events_are_order_aware(tmp_path: Path) -> None:
    # Attribute-level last-event-wins (all verified against live
    # collection): module-level False→True / False→del / False→+=1 and
    # class-level False→True re-enable; a lone module-level False stays
    # out. The lint flags every re-enable spelling, so these pins guard
    # the mirror model itself, not reachable tree shapes.
    src = _write_module(
        tmp_path,
        "test_are.py",
        "class TestC:\n"
        "    def test_x(self): pass\n"
        "TestC.__test__ = False\n"
        "TestC.__test__ = True\n"
        "class TestD:\n"
        "    def test_x(self): pass\n"
        "TestD.__test__ = False\n"
        "del TestD.__test__\n"
        "class TestE:\n"
        "    def test_x(self): pass\n"
        "TestE.__test__ = False\n"
        "TestE.__test__ += 1\n"
        "class TestF:\n"
        "    def test_x(self): pass\n"
        "    test_x.__test__ = False\n"
        "    test_x.__test__ = True\n"
        "class TestG:\n"
        "    def test_x(self): pass\n"
        "TestG.__test__ = False\n",
    )
    assert sorted(nodeids.ast_test_ids(src, "testcases/test_are.py")) == [
        "testcases/test_are.py::TestC::test_x",
        "testcases/test_are.py::TestD::test_x",
        "testcases/test_are.py::TestE::test_x",
        "testcases/test_are.py::TestF::test_x",
    ]
    bare = _write_module(
        tmp_path,
        "test_baa.py",
        "__test__ = False\n__test__ += 1\ndef test_x(): pass\n",
    )
    assert nodeids.ast_test_ids(bare, "testcases/test_baa.py") == ["testcases/test_baa.py::test_x"]


def test_ast_ids_bare_attribute_annotation_preserves_optout(tmp_path: Path) -> None:
    # A bare `X.__test__: bool` binds nothing at runtime (verified:
    # pytest stays opted out at module and class level), so it is a
    # non-event in the mirror -- unlike a valued rebind, which
    # re-enables. Mirrors `_scope_flag_off`'s value rule and the lint.
    src = _write_module(
        tmp_path,
        "test_baa2.py",
        "class TestC:\n"
        "    def test_x(self): pass\n"
        "TestC.__test__ = False\n"
        "TestC.__test__: bool\n"
        "class TestD:\n"
        "    def test_x(self): pass\n"
        "    test_x.__test__ = False\n"
        "    test_x.__test__: bool\n",
    )
    assert nodeids.ast_test_ids(src, "testcases/test_baa2.py") == []


def test_ast_ids_pytest_exclusions_emit_as_phantoms(tmp_path: Path) -> None:
    # Deliberate phantom-safe omissions (all verified skipped by
    # pytest, all lint-silent): the mirror emits what pytest excludes,
    # which fails loudly via conformance in collected files and
    # over-guards in bare files -- never a silent miss. Locks the
    # documented decision, in particular that fixtures must NOT be
    # excluded by decorator name (unsound: a non-pytest `fixture`
    # decorator would flip the phantom to a miss).
    src = _write_module(
        tmp_path,
        "test_ph.py",
        "import abc\n"
        "import pytest\n"
        "class TestNew:\n"
        "    def __new__(cls):\n"
        "        return super().__new__(cls)\n"
        "    def test_x(self): pass\n"
        "class TestAbs(metaclass=abc.ABCMeta):\n"
        "    @abc.abstractmethod\n"
        "    def thing(self): ...\n"
        "    def test_x(self): pass\n"
        "@pytest.fixture\n"
        "def test_as_fixture():\n"
        "    return 1\n"
        "class Base:\n"
        "    __test__ = False\n"
        "    def test_b(self): pass\n"
        "class TestSubInh(Base):\n"
        "    def test_s(self): pass\n",
    )
    assert sorted(nodeids.ast_test_ids(src, "testcases/test_ph.py")) == [
        "testcases/test_ph.py::TestAbs::test_x",
        "testcases/test_ph.py::TestNew::test_x",
        "testcases/test_ph.py::TestSubInh::test_b",
        "testcases/test_ph.py::TestSubInh::test_s",
        "testcases/test_ph.py::test_as_fixture",
    ]
    assert nodeids.bare_file_idiom_violations(src) == []


def test_bare_file_idiom_flags_class_decorators_and_keywords(tmp_path: Path) -> None:
    # Object-level vectors the static mirror cannot see (all verified
    # collected live): a decorator can swap or augment the class object
    # and a metaclass can inject methods. Each leg pins the mirror miss
    # the lint covers. Gated on Test*-reachable classes (a decorator on
    # an uninherited helper cannot feed a node id); only dotted
    # `metaclass=abc.ABCMeta` is silent (phantom-safe, deliberately
    # unmirrored -- bare-name ABCMeta still flags).
    swap = _write_module(
        tmp_path,
        "test_dec1.py",
        "class _Other:\n"
        "    def test_y(self): pass\n"
        "    def test_z(self): pass\n"
        "def _swap(cls):\n"
        "    return _Other\n"
        "@_swap\n"
        "class TestC:\n"
        "    def test_x(self): pass\n",
    )
    assert nodeids.ast_test_ids(swap, "testcases/test_dec1.py") == [
        "testcases/test_dec1.py::TestC::test_x"
    ]
    assert any("decorated class `TestC`" in v for v in nodeids.bare_file_idiom_violations(swap))
    injected = _write_module(
        tmp_path,
        "test_dec2.py",
        "from helpers import add_tests\n@add_tests\nclass TestC:\n    def test_x(self): pass\n",
    )
    assert nodeids.ast_test_ids(injected, "testcases/test_dec2.py") == [
        "testcases/test_dec2.py::TestC::test_x"
    ]
    assert any("decorated class `TestC`" in v for v in nodeids.bare_file_idiom_violations(injected))
    meta = _write_module(
        tmp_path,
        "test_dec3.py",
        "class TestC(metaclass=_Meta):\n    def test_x(self): pass\n",
    )
    assert nodeids.ast_test_ids(meta, "testcases/test_dec3.py") == [
        "testcases/test_dec3.py::TestC::test_x"
    ]
    assert any(
        "class keyword `metaclass` on `TestC`" in v
        for v in nodeids.bare_file_idiom_violations(meta)
    )
    inherited = _write_module(
        tmp_path,
        "test_dec4.py",
        "from helpers import add_tests\n"
        "@add_tests\n"
        "class Base:\n"
        "    def test_x(self): pass\n"
        "class TestSub(Base):\n"
        "    pass\n",
    )
    assert nodeids.ast_test_ids(inherited, "testcases/test_dec4.py") == [
        "testcases/test_dec4.py::TestSub::test_x"
    ]
    assert any("decorated class `Base`" in v for v in nodeids.bare_file_idiom_violations(inherited))
    helper = _write_module(
        tmp_path,
        "test_dec5.py",
        "@dataclass\nclass Helper:\n    x: int\ndef test_x(): pass\n",
    )
    assert nodeids.bare_file_idiom_violations(helper) == []
    barename = _write_module(
        tmp_path,
        "test_dec6.py",
        "from abc import ABCMeta\nclass TestC(metaclass=ABCMeta):\n    def test_x(self): pass\n",
    )
    assert any(
        "class keyword `metaclass` on `TestC`" in v
        for v in nodeids.bare_file_idiom_violations(barename)
    )


def test_bare_file_idiom_flags_testcase_bases(tmp_path: Path) -> None:
    # pytest collects `unittest.TestCase` subclasses regardless of the
    # Test* name rule (verified live: direct, transitive via Mid, and
    # IsolatedAsyncioTestCase) while the mirror emits Test*-named
    # classes only. Each leg pins the mirror miss the lint covers. The
    # arm is ungated by relevance (a TestCase head feeds node ids by
    # itself); `from unittest import TestCase as TC` aliasing stays a
    # documented residual (silence pinned).
    direct = _write_module(
        tmp_path,
        "test_tc1.py",
        "import unittest\nclass Helper(unittest.TestCase):\n    def test_x(self): pass\n",
    )
    assert nodeids.ast_test_ids(direct, "testcases/test_tc1.py") == []
    assert nodeids.bare_file_idiom_violations(direct) == [
        "line 2: `Helper` inherits TestCase (mirror only emits Test*-named classes)"
    ]
    transitive = _write_module(
        tmp_path,
        "test_tc2.py",
        "import unittest\n"
        "class Mid(unittest.TestCase):\n"
        "    def test_m(self): pass\n"
        "class Helper(Mid):\n"
        "    def test_h(self): pass\n",
    )
    assert nodeids.ast_test_ids(transitive, "testcases/test_tc2.py") == []
    assert nodeids.bare_file_idiom_violations(transitive) == [
        "line 2: `Mid` inherits TestCase (mirror only emits Test*-named classes)"
    ]
    async_case = _write_module(
        tmp_path,
        "test_tc3.py",
        "import unittest\n"
        "class AsyncH(unittest.IsolatedAsyncioTestCase):\n"
        "    async def test_async_tc(self): pass\n",
    )
    assert nodeids.ast_test_ids(async_case, "testcases/test_tc3.py") == []
    assert nodeids.bare_file_idiom_violations(async_case) == [
        "line 2: `AsyncH` inherits TestCase (mirror only emits Test*-named classes)"
    ]
    bare_name = _write_module(
        tmp_path,
        "test_tc4.py",
        "from unittest import TestCase\nclass Helper(TestCase):\n    def test_x(self): pass\n",
    )
    assert nodeids.ast_test_ids(bare_name, "testcases/test_tc4.py") == []
    # The bound name `TestCase` already trips the test-named-import arm;
    # the TestCase arm adds the precise message.
    assert nodeids.bare_file_idiom_violations(bare_name) == [
        "line 1: test-named import `TestCase`",
        "line 2: `Helper` inherits TestCase (mirror only emits Test*-named classes)",
    ]
    aliased = _write_module(
        tmp_path,
        "test_tc5.py",
        "from unittest import TestCase as TC\nclass Helper(TC):\n    def test_x(self): pass\n",
    )
    assert nodeids.ast_test_ids(aliased, "testcases/test_tc5.py") == []
    assert nodeids.bare_file_idiom_violations(aliased) == []


def test_bare_file_idiom_flags_phantom_kills(tmp_path: Path) -> None:
    # Runtime kills the static mirror cannot see (all verified: pytest
    # collects zero): in a steady-bare file the mirror phantom lands in
    # the live set and suppresses the missing flag, hiding a removal.
    # Each leg pins the mirror miss the lint covers. Direct plain-name
    # dels and direct falsy flags stay silent (mirrored -- locked by
    # the order-awareness and del-flag pins).
    attr_del = _write_module(
        tmp_path,
        "test_dela.py",
        "class TestC:\n    def test_x(self): pass\ndel TestC.test_x\n",
    )
    assert nodeids.ast_test_ids(attr_del, "testcases/test_dela.py") == [
        "testcases/test_dela.py::TestC::test_x"
    ]
    assert nodeids.bare_file_idiom_violations(attr_del) == [
        "line 3: deleted test attribute `test_x` (mirror sees plain-name dels only)"
    ]
    ns_del = _write_module(
        tmp_path,
        "test_deln.py",
        "def test_x(): pass\ndel globals()['test_x']\n",
    )
    assert nodeids.ast_test_ids(ns_del, "testcases/test_deln.py") == [
        "testcases/test_deln.py::test_x"
    ]
    assert nodeids.bare_file_idiom_violations(ns_del) == [
        "line 2: test-named namespace delete via `globals`"
    ]
    nested_flag = _write_module(
        tmp_path,
        "test_nflag.py",
        "if True:\n    __test__ = False\ndef test_x(): pass\n",
    )
    assert nodeids.ast_test_ids(nested_flag, "testcases/test_nflag.py") == [
        "testcases/test_nflag.py::test_x"
    ]
    assert nodeids.bare_file_idiom_violations(nested_flag) == [
        "line 2: nested `__test__` flag (mirror reads direct body only)"
    ]
    nested_attr_flag = _write_module(
        tmp_path,
        "test_nflag2.py",
        "class TestC:\n    def test_x(self): pass\nif True:\n    TestC.__test__ = False\n",
    )
    assert nodeids.ast_test_ids(nested_attr_flag, "testcases/test_nflag2.py") == [
        "testcases/test_nflag2.py::TestC::test_x"
    ]
    assert nodeids.bare_file_idiom_violations(nested_attr_flag) == [
        "line 4: nested `__test__` flag (mirror reads direct body only)"
    ]
    nested_del = _write_module(
        tmp_path,
        "test_ndel.py",
        "def test_x(): pass\nif True:\n    del test_x\n",
    )
    assert nodeids.ast_test_ids(nested_del, "testcases/test_ndel.py") == [
        "testcases/test_ndel.py::test_x"
    ]
    assert nodeids.bare_file_idiom_violations(nested_del) == [
        "line 3: nested delete of `test_x` (mirror reads direct body only)"
    ]


def test_bare_file_idiom_flags_namespace_kill_calls(tmp_path: Path) -> None:
    # Method-call namespace kills (all verified: pytest drops the
    # test): the dunder twin of subscript deletes plus `pop`/`popitem`.
    # Each leg pins the mirror miss the lint covers. Plain keys stay
    # silent (a non-string key cannot name a test; the KeyError is
    # loud), as do non-namespace receivers and 0-arg `pop`
    # (TypeError-dead). `popitem` removes an unknowable key (dynamic).
    delitem = _write_module(
        tmp_path,
        "test_nk1.py",
        "def test_x(): pass\ndef test_y(): pass\nglobals().__delitem__('test_x')\n",
    )
    assert sorted(nodeids.ast_test_ids(delitem, "testcases/test_nk1.py")) == [
        "testcases/test_nk1.py::test_x",
        "testcases/test_nk1.py::test_y",
    ]
    assert nodeids.bare_file_idiom_violations(delitem) == [
        "line 3: test-named namespace delete via `__delitem__`"
    ]
    delitem_unbound = _write_module(
        tmp_path,
        "test_nk2.py",
        "def test_x(): pass\ndef test_y(): pass\ndict.__delitem__(globals(), 'test_x')\n",
    )
    assert sorted(nodeids.ast_test_ids(delitem_unbound, "testcases/test_nk2.py")) == [
        "testcases/test_nk2.py::test_x",
        "testcases/test_nk2.py::test_y",
    ]
    assert nodeids.bare_file_idiom_violations(delitem_unbound) == [
        "line 3: test-named namespace delete via `__delitem__`"
    ]
    pop = _write_module(
        tmp_path,
        "test_nk3.py",
        "def test_a(): pass\ndef test_b(): pass\nglobals().pop('test_a')\n",
    )
    assert sorted(nodeids.ast_test_ids(pop, "testcases/test_nk3.py")) == [
        "testcases/test_nk3.py::test_a",
        "testcases/test_nk3.py::test_b",
    ]
    assert nodeids.bare_file_idiom_violations(pop) == [
        "line 3: test-named namespace delete via `pop`"
    ]
    pop_unbound = _write_module(
        tmp_path,
        "test_nk4.py",
        "def test_a(): pass\ndef test_b(): pass\ndict.pop(globals(), 'test_a')\n",
    )
    assert sorted(nodeids.ast_test_ids(pop_unbound, "testcases/test_nk4.py")) == [
        "testcases/test_nk4.py::test_a",
        "testcases/test_nk4.py::test_b",
    ]
    assert nodeids.bare_file_idiom_violations(pop_unbound) == [
        "line 3: test-named namespace delete via `pop`"
    ]
    popitem = _write_module(
        tmp_path,
        "test_nk5.py",
        "def test_a(): pass\ndef test_b(): pass\nglobals().popitem()\n",
    )
    assert sorted(nodeids.ast_test_ids(popitem, "testcases/test_nk5.py")) == [
        "testcases/test_nk5.py::test_a",
        "testcases/test_nk5.py::test_b",
    ]
    assert nodeids.bare_file_idiom_violations(popitem) == [
        "line 3: dynamic namespace delete via `popitem`"
    ]
    pop_dunder = _write_module(
        tmp_path,
        "test_nk6.py",
        "def test_a(): pass\ndef test_b(): pass\nglobals().pop('__test__')\n",
    )
    assert sorted(nodeids.ast_test_ids(pop_dunder, "testcases/test_nk6.py")) == [
        "testcases/test_nk6.py::test_a",
        "testcases/test_nk6.py::test_b",
    ]
    assert nodeids.bare_file_idiom_violations(pop_dunder) == [
        "line 3: deleted `__test__` flag via `pop`"
    ]
    pop_dynamic = _write_module(
        tmp_path,
        "test_nk7.py",
        "def test_a(): pass\ndef test_b(): pass\nglobals().pop(key)\n",
    )
    assert sorted(nodeids.ast_test_ids(pop_dynamic, "testcases/test_nk7.py")) == [
        "testcases/test_nk7.py::test_a",
        "testcases/test_nk7.py::test_b",
    ]
    assert nodeids.bare_file_idiom_violations(pop_dynamic) == [
        "line 3: dynamic namespace delete via `pop`"
    ]
    pop_plain = _write_module(
        tmp_path,
        "test_nk8.py",
        "def test_a(): pass\ndef test_b(): pass\nglobals().pop(123)\n",
    )
    assert sorted(nodeids.ast_test_ids(pop_plain, "testcases/test_nk8.py")) == [
        "testcases/test_nk8.py::test_a",
        "testcases/test_nk8.py::test_b",
    ]
    assert nodeids.bare_file_idiom_violations(pop_plain) == []
    pop_local = _write_module(
        tmp_path,
        "test_nk9.py",
        "d = {}\nd.pop('test_x')\ndef test_y(): pass\n",
    )
    assert nodeids.ast_test_ids(pop_local, "testcases/test_nk9.py") == [
        "testcases/test_nk9.py::test_y"
    ]
    assert nodeids.bare_file_idiom_violations(pop_local) == []
    pop_funcbody = _write_module(
        tmp_path,
        "test_nk10.py",
        "def test_fbody(): pass\ndef _setup():\n    globals().pop('test_fbody')\n",
    )
    assert nodeids.ast_test_ids(pop_funcbody, "testcases/test_nk10.py") == [
        "testcases/test_nk10.py::test_fbody"
    ]
    assert nodeids.bare_file_idiom_violations(pop_funcbody) == [
        "line 3: test-named namespace delete via `pop`"
    ]


def test_bare_file_idiom_flags_shadowing_binds(tmp_path: Path) -> None:
    # Except-as cleanup and type aliases destroy shadowing test
    # bindings (all verified: pytest drops the test) while the mirror
    # emits the phantom. Fresh names are provably harmless (the bound
    # value -- exception instance / TypeAliasType -- is never
    # collected) and stay silent. The opted-out except-as-`__test__`
    # leg pins the miss direction (verified collected).
    shadowed = _write_module(
        tmp_path,
        "test_sb1.py",
        "def test_victim(): pass\n"
        "try:\n"
        "    raise ValueError(1)\n"
        "except ValueError as test_victim:\n"
        "    pass\n",
    )
    assert nodeids.ast_test_ids(shadowed, "testcases/test_sb1.py") == [
        "testcases/test_sb1.py::test_victim"
    ]
    assert nodeids.bare_file_idiom_violations(shadowed) == [
        "line 4: except-as deletes test binding `test_victim` (mirror cannot see handler cleanup)"
    ]
    fresh = _write_module(
        tmp_path,
        "test_sb2.py",
        "def test_x(): pass\ntry:\n    pass\nexcept ValueError as test_exc:\n    pass\n",
    )
    assert nodeids.ast_test_ids(fresh, "testcases/test_sb2.py") == ["testcases/test_sb2.py::test_x"]
    assert nodeids.bare_file_idiom_violations(fresh) == []
    except_flag = _write_module(
        tmp_path,
        "test_sb3.py",
        "__test__ = False\n"
        "def test_a(): pass\n"
        "try:\n"
        "    raise ValueError(1)\n"
        "except ValueError as __test__:\n"
        "    pass\n",
    )
    assert nodeids.ast_test_ids(except_flag, "testcases/test_sb3.py") == []
    assert nodeids.bare_file_idiom_violations(except_flag) == [
        "line 5: except-as deletes `__test__` flag (re-enables collection)"
    ]
    alias_shadow = _write_module(
        tmp_path,
        "test_sb4.py",
        "def test_v(): pass\ntype test_v = int\n",
    )
    assert nodeids.ast_test_ids(alias_shadow, "testcases/test_sb4.py") == [
        "testcases/test_sb4.py::test_v"
    ]
    assert nodeids.bare_file_idiom_violations(alias_shadow) == [
        "line 2: type alias shadows test binding `test_v` (mirror cannot see aliases)"
    ]
    alias_class = _write_module(
        tmp_path,
        "test_sb5.py",
        "class TestC:\n    def test_x(self): pass\ntype TestC = int\n",
    )
    assert nodeids.ast_test_ids(alias_class, "testcases/test_sb5.py") == [
        "testcases/test_sb5.py::TestC::test_x"
    ]
    assert nodeids.bare_file_idiom_violations(alias_class) == [
        "line 3: type alias shadows test binding `TestC` (mirror cannot see aliases)"
    ]
    alias_fresh = _write_module(
        tmp_path,
        "test_sb6.py",
        "def test_ok(): pass\ntype test_fresh = int\n",
    )
    assert nodeids.ast_test_ids(alias_fresh, "testcases/test_sb6.py") == [
        "testcases/test_sb6.py::test_ok"
    ]
    assert nodeids.bare_file_idiom_violations(alias_fresh) == []
    alias_flag = _write_module(
        tmp_path,
        "test_sb7.py",
        "def test_a(): pass\ntype __test__ = bool\n",
    )
    assert nodeids.ast_test_ids(alias_flag, "testcases/test_sb7.py") == [
        "testcases/test_sb7.py::test_a"
    ]
    assert nodeids.bare_file_idiom_violations(alias_flag) == ["line 2: non-False `__test__` flag"]
    alias_init = _write_module(
        tmp_path,
        "test_sb8.py",
        "class TestC:\n    type __init__ = int\n    def test_x(self): pass\n",
    )
    assert nodeids.ast_test_ids(alias_init, "testcases/test_sb8.py") == [
        "testcases/test_sb8.py::TestC::test_x"
    ]
    assert nodeids.bare_file_idiom_violations(alias_init) == [
        "line 2: `__init__` rebind (mirror sees def/del only)"
    ]


def test_bare_file_idiom_flags_namespace_update_calls(tmp_path: Path) -> None:
    # `ns.update(...)` kills and installs (all verified): keyword and
    # dict-literal keys rank like subscript keys; other positionals,
    # `*args`, and `**`-unpacking are dynamic; bare `update()` is a
    # no-op. Each leg pins the mirror miss the lint covers. Plain keys
    # and non-namespace receivers stay silent.
    kwargs = _write_module(
        tmp_path,
        "test_upd1.py",
        "def test_x(): pass\ndef test_y(): pass\nglobals().update(test_x=None, test_y=None)\n",
    )
    assert sorted(nodeids.ast_test_ids(kwargs, "testcases/test_upd1.py")) == [
        "testcases/test_upd1.py::test_x",
        "testcases/test_upd1.py::test_y",
    ]
    assert nodeids.bare_file_idiom_violations(kwargs) == [
        "line 3: test-named namespace update via `update`"
    ]
    flag = _write_module(
        tmp_path,
        "test_upd2.py",
        "def test_x(): pass\nglobals().update(__test__=False)\n",
    )
    assert nodeids.ast_test_ids(flag, "testcases/test_upd2.py") == [
        "testcases/test_upd2.py::test_x"
    ]
    assert nodeids.bare_file_idiom_violations(flag) == ["line 2: `__test__` flag via `update`"]
    plain_kw = _write_module(
        tmp_path,
        "test_upd3.py",
        "def test_x(): pass\nglobals().update(other=1)\n",
    )
    assert nodeids.ast_test_ids(plain_kw, "testcases/test_upd3.py") == [
        "testcases/test_upd3.py::test_x"
    ]
    assert nodeids.bare_file_idiom_violations(plain_kw) == []
    dict_kill = _write_module(
        tmp_path,
        "test_upd4.py",
        "def test_x(): pass\ndef test_y(): pass\nglobals().update({'test_x': None})\n",
    )
    assert sorted(nodeids.ast_test_ids(dict_kill, "testcases/test_upd4.py")) == [
        "testcases/test_upd4.py::test_x",
        "testcases/test_upd4.py::test_y",
    ]
    assert nodeids.bare_file_idiom_violations(dict_kill) == [
        "line 3: test-named namespace update via `update`"
    ]
    dict_flag = _write_module(
        tmp_path,
        "test_upd5.py",
        "def test_x(): pass\nglobals().update({'__test__': False})\n",
    )
    assert nodeids.ast_test_ids(dict_flag, "testcases/test_upd5.py") == [
        "testcases/test_upd5.py::test_x"
    ]
    assert nodeids.bare_file_idiom_violations(dict_flag) == ["line 2: `__test__` flag via `update`"]
    dict_plain = _write_module(
        tmp_path,
        "test_upd6.py",
        "def test_x(): pass\nglobals().update({'count': 0})\n",
    )
    assert nodeids.ast_test_ids(dict_plain, "testcases/test_upd6.py") == [
        "testcases/test_upd6.py::test_x"
    ]
    assert nodeids.bare_file_idiom_violations(dict_plain) == []
    positional = _write_module(
        tmp_path,
        "test_upd7.py",
        "def test_x(): pass\nglobals().update(d)\n",
    )
    assert nodeids.ast_test_ids(positional, "testcases/test_upd7.py") == [
        "testcases/test_upd7.py::test_x"
    ]
    assert nodeids.bare_file_idiom_violations(positional) == [
        "line 2: dynamic namespace update via `update`"
    ]
    unpacking = _write_module(
        tmp_path,
        "test_upd8.py",
        "def test_x(): pass\nglobals().update(**kw)\n",
    )
    assert nodeids.ast_test_ids(unpacking, "testcases/test_upd8.py") == [
        "testcases/test_upd8.py::test_x"
    ]
    assert nodeids.bare_file_idiom_violations(unpacking) == [
        "line 2: dynamic namespace update via `update`"
    ]
    bare = _write_module(
        tmp_path,
        "test_upd9.py",
        "def test_x(): pass\nglobals().update()\n",
    )
    assert nodeids.ast_test_ids(bare, "testcases/test_upd9.py") == [
        "testcases/test_upd9.py::test_x"
    ]
    assert nodeids.bare_file_idiom_violations(bare) == []
    unbound = _write_module(
        tmp_path,
        "test_upd10.py",
        "def test_x(): pass\ndef test_y(): pass\ndict.update(globals(), test_x=None)\n",
    )
    assert sorted(nodeids.ast_test_ids(unbound, "testcases/test_upd10.py")) == [
        "testcases/test_upd10.py::test_x",
        "testcases/test_upd10.py::test_y",
    ]
    assert nodeids.bare_file_idiom_violations(unbound) == [
        "line 3: test-named namespace update via `update`"
    ]
    funcbody = _write_module(
        tmp_path,
        "test_upd11.py",
        "def test_fbody(): pass\ndef _setup():\n    globals().update(test_fbody=None)\n",
    )
    assert nodeids.ast_test_ids(funcbody, "testcases/test_upd11.py") == [
        "testcases/test_upd11.py::test_fbody"
    ]
    assert nodeids.bare_file_idiom_violations(funcbody) == [
        "line 3: test-named namespace update via `update`"
    ]
    local = _write_module(
        tmp_path,
        "test_upd12.py",
        "d = {}\nd.update(test_x=None)\ndef test_y(): pass\n",
    )
    assert nodeids.ast_test_ids(local, "testcases/test_upd12.py") == [
        "testcases/test_upd12.py::test_y"
    ]
    assert nodeids.bare_file_idiom_violations(local) == []


def test_bare_file_idiom_flags_namespace_setdefault_calls(tmp_path: Path) -> None:
    # `ns.setdefault(...)` installs (verified collecting): miss
    # direction, transition-loud, pinned here for family completeness.
    # `setdefault` never overwrites, so all messages are
    # write-direction. Plain keys, non-namespace receivers, and 0-arg
    # calls stay silent.
    install = _write_module(
        tmp_path,
        "test_sdf1.py",
        "globals().setdefault('test_new', lambda: None)\ndef test_x(): pass\n",
    )
    assert nodeids.ast_test_ids(install, "testcases/test_sdf1.py") == [
        "testcases/test_sdf1.py::test_x"
    ]
    assert nodeids.bare_file_idiom_violations(install) == [
        "line 1: test-named namespace write via `setdefault`"
    ]
    unbound = _write_module(
        tmp_path,
        "test_sdf2.py",
        "dict.setdefault(globals(), 'test_new', lambda: None)\ndef test_x(): pass\n",
    )
    assert nodeids.ast_test_ids(unbound, "testcases/test_sdf2.py") == [
        "testcases/test_sdf2.py::test_x"
    ]
    assert nodeids.bare_file_idiom_violations(unbound) == [
        "line 1: test-named namespace write via `setdefault`"
    ]
    dunder = _write_module(
        tmp_path,
        "test_sdf3.py",
        "def test_x(): pass\nglobals().setdefault('__test__', False)\n",
    )
    assert nodeids.ast_test_ids(dunder, "testcases/test_sdf3.py") == [
        "testcases/test_sdf3.py::test_x"
    ]
    assert nodeids.bare_file_idiom_violations(dunder) == [
        "line 2: `__test__` flag via `setdefault`"
    ]
    dynamic = _write_module(
        tmp_path,
        "test_sdf4.py",
        "def test_x(): pass\nglobals().setdefault(key, 1)\n",
    )
    assert nodeids.ast_test_ids(dynamic, "testcases/test_sdf4.py") == [
        "testcases/test_sdf4.py::test_x"
    ]
    assert nodeids.bare_file_idiom_violations(dynamic) == [
        "line 2: dynamic namespace write via `setdefault`"
    ]
    plain = _write_module(
        tmp_path,
        "test_sdf5.py",
        "def test_x(): pass\nglobals().setdefault('count', 0)\n",
    )
    assert nodeids.ast_test_ids(plain, "testcases/test_sdf5.py") == [
        "testcases/test_sdf5.py::test_x"
    ]
    assert nodeids.bare_file_idiom_violations(plain) == []
    local = _write_module(
        tmp_path,
        "test_sdf6.py",
        "d = {}\nd.setdefault('test_x', f)\ndef test_y(): pass\n",
    )
    assert nodeids.ast_test_ids(local, "testcases/test_sdf6.py") == [
        "testcases/test_sdf6.py::test_y"
    ]
    assert nodeids.bare_file_idiom_violations(local) == []
    funcbody = _write_module(
        tmp_path,
        "test_sdf7.py",
        "def test_fbody(): pass\ndef _setup():\n    globals().setdefault('test_fb2', make())\n",
    )
    assert nodeids.ast_test_ids(funcbody, "testcases/test_sdf7.py") == [
        "testcases/test_sdf7.py::test_fbody"
    ]
    assert nodeids.bare_file_idiom_violations(funcbody) == [
        "line 3: test-named namespace write via `setdefault`"
    ]


def test_bare_file_idiom_flags_namespace_ior_calls(tmp_path: Path) -> None:
    # `ns.__ior__(...)` merges in place (verified kills, installs,
    # and flag writes): the method-call spelling of `|=`. Dict-literal
    # operands rank their keys; other operands are dynamic. Bare calls
    # and keywords are TypeError-dead (verified loud) and stay silent,
    # as do pure `__or__` and non-namespace receivers.
    kill = _write_module(
        tmp_path,
        "test_ior1.py",
        "def test_x(): pass\ndef test_y(): pass\nglobals().__ior__({'test_x': None})\n",
    )
    assert sorted(nodeids.ast_test_ids(kill, "testcases/test_ior1.py")) == [
        "testcases/test_ior1.py::test_x",
        "testcases/test_ior1.py::test_y",
    ]
    assert nodeids.bare_file_idiom_violations(kill) == [
        "line 3: test-named namespace update via `__ior__`"
    ]
    unbound = _write_module(
        tmp_path,
        "test_ior2.py",
        "def test_x(): pass\ndef test_y(): pass\ndict.__ior__(globals(), {'test_x': None})\n",
    )
    assert sorted(nodeids.ast_test_ids(unbound, "testcases/test_ior2.py")) == [
        "testcases/test_ior2.py::test_x",
        "testcases/test_ior2.py::test_y",
    ]
    assert nodeids.bare_file_idiom_violations(unbound) == [
        "line 3: test-named namespace update via `__ior__`"
    ]
    install = _write_module(
        tmp_path,
        "test_ior3.py",
        "globals().__ior__({'test_new': lambda: None})\ndef test_x(): pass\n",
    )
    assert nodeids.ast_test_ids(install, "testcases/test_ior3.py") == [
        "testcases/test_ior3.py::test_x"
    ]
    assert nodeids.bare_file_idiom_violations(install) == [
        "line 1: test-named namespace update via `__ior__`"
    ]
    flag = _write_module(
        tmp_path,
        "test_ior4.py",
        "def test_x(): pass\nglobals().__ior__({'__test__': False})\n",
    )
    assert nodeids.ast_test_ids(flag, "testcases/test_ior4.py") == [
        "testcases/test_ior4.py::test_x"
    ]
    assert nodeids.bare_file_idiom_violations(flag) == ["line 2: `__test__` flag via `__ior__`"]
    plain = _write_module(
        tmp_path,
        "test_ior5.py",
        "def test_x(): pass\nglobals().__ior__({'count': 0})\n",
    )
    assert nodeids.ast_test_ids(plain, "testcases/test_ior5.py") == [
        "testcases/test_ior5.py::test_x"
    ]
    assert nodeids.bare_file_idiom_violations(plain) == []
    dynamic = _write_module(
        tmp_path,
        "test_ior6.py",
        "def test_x(): pass\nglobals().__ior__(d)\n",
    )
    assert nodeids.ast_test_ids(dynamic, "testcases/test_ior6.py") == [
        "testcases/test_ior6.py::test_x"
    ]
    assert nodeids.bare_file_idiom_violations(dynamic) == [
        "line 2: dynamic namespace update via `__ior__`"
    ]
    bare = _write_module(
        tmp_path,
        "test_ior7.py",
        "def test_x(): pass\nglobals().__ior__()\n",
    )
    assert nodeids.ast_test_ids(bare, "testcases/test_ior7.py") == [
        "testcases/test_ior7.py::test_x"
    ]
    assert nodeids.bare_file_idiom_violations(bare) == []
    kwargs_dead = _write_module(
        tmp_path,
        "test_ior8.py",
        "def test_x(): pass\nglobals().__ior__(test_x=None)\n",
    )
    assert nodeids.ast_test_ids(kwargs_dead, "testcases/test_ior8.py") == [
        "testcases/test_ior8.py::test_x"
    ]
    assert nodeids.bare_file_idiom_violations(kwargs_dead) == []
    or_pure = _write_module(
        tmp_path,
        "test_ior9.py",
        "def test_x(): pass\nglobals().__or__({'test_x': None})\n",
    )
    assert nodeids.ast_test_ids(or_pure, "testcases/test_ior9.py") == [
        "testcases/test_ior9.py::test_x"
    ]
    assert nodeids.bare_file_idiom_violations(or_pure) == []
    local = _write_module(
        tmp_path,
        "test_ior10.py",
        "d = {}\nd.__ior__({'test_x': None})\ndef test_y(): pass\n",
    )
    assert nodeids.ast_test_ids(local, "testcases/test_ior10.py") == [
        "testcases/test_ior10.py::test_y"
    ]
    assert nodeids.bare_file_idiom_violations(local) == []
    funcbody = _write_module(
        tmp_path,
        "test_ior11.py",
        "def test_fbody(): pass\ndef _setup():\n    globals().__ior__({'test_fbody': None})\n",
    )
    assert nodeids.ast_test_ids(funcbody, "testcases/test_ior11.py") == [
        "testcases/test_ior11.py::test_fbody"
    ]
    assert nodeids.bare_file_idiom_violations(funcbody) == [
        "line 3: test-named namespace update via `__ior__`"
    ]


def test_bare_file_idiom_flags_namespace_init_calls(tmp_path: Path) -> None:
    # `ns.__init__(...)` merges (verified: dict.__init__ updates in
    # place, with live kwargs): same key rules as `update`. Bare calls
    # are no-ops; `super().__init__()` and plain-object receivers stay
    # silent via receiver gating.
    kill = _write_module(
        tmp_path,
        "test_ini1.py",
        "def test_x(): pass\ndef test_y(): pass\nglobals().__init__({'test_x': None})\n",
    )
    assert sorted(nodeids.ast_test_ids(kill, "testcases/test_ini1.py")) == [
        "testcases/test_ini1.py::test_x",
        "testcases/test_ini1.py::test_y",
    ]
    assert nodeids.bare_file_idiom_violations(kill) == [
        "line 3: test-named namespace update via `__init__`"
    ]
    kwargs_kill = _write_module(
        tmp_path,
        "test_ini2.py",
        "def test_x(): pass\nglobals().__init__(test_x=None)\n",
    )
    assert nodeids.ast_test_ids(kwargs_kill, "testcases/test_ini2.py") == [
        "testcases/test_ini2.py::test_x"
    ]
    assert nodeids.bare_file_idiom_violations(kwargs_kill) == [
        "line 2: test-named namespace update via `__init__`"
    ]
    unbound = _write_module(
        tmp_path,
        "test_ini3.py",
        "def test_x(): pass\ndef test_y(): pass\ndict.__init__(globals(), {'test_x': None})\n",
    )
    assert sorted(nodeids.ast_test_ids(unbound, "testcases/test_ini3.py")) == [
        "testcases/test_ini3.py::test_x",
        "testcases/test_ini3.py::test_y",
    ]
    assert nodeids.bare_file_idiom_violations(unbound) == [
        "line 3: test-named namespace update via `__init__`"
    ]
    install = _write_module(
        tmp_path,
        "test_ini4.py",
        "globals().__init__({'test_new': lambda: None})\ndef test_x(): pass\n",
    )
    assert nodeids.ast_test_ids(install, "testcases/test_ini4.py") == [
        "testcases/test_ini4.py::test_x"
    ]
    assert nodeids.bare_file_idiom_violations(install) == [
        "line 1: test-named namespace update via `__init__`"
    ]
    flag = _write_module(
        tmp_path,
        "test_ini5.py",
        "def test_x(): pass\nglobals().__init__({'__test__': False})\n",
    )
    assert nodeids.ast_test_ids(flag, "testcases/test_ini5.py") == [
        "testcases/test_ini5.py::test_x"
    ]
    assert nodeids.bare_file_idiom_violations(flag) == ["line 2: `__test__` flag via `__init__`"]
    kwargs_flag = _write_module(
        tmp_path,
        "test_ini6.py",
        "def test_x(): pass\nglobals().__init__(__test__=False)\n",
    )
    assert nodeids.ast_test_ids(kwargs_flag, "testcases/test_ini6.py") == [
        "testcases/test_ini6.py::test_x"
    ]
    assert nodeids.bare_file_idiom_violations(kwargs_flag) == [
        "line 2: `__test__` flag via `__init__`"
    ]
    dict_plain = _write_module(
        tmp_path,
        "test_ini7.py",
        "def test_x(): pass\nglobals().__init__({'count': 0})\n",
    )
    assert nodeids.ast_test_ids(dict_plain, "testcases/test_ini7.py") == [
        "testcases/test_ini7.py::test_x"
    ]
    assert nodeids.bare_file_idiom_violations(dict_plain) == []
    kwargs_plain = _write_module(
        tmp_path,
        "test_ini8.py",
        "def test_x(): pass\nglobals().__init__(other=1)\n",
    )
    assert nodeids.ast_test_ids(kwargs_plain, "testcases/test_ini8.py") == [
        "testcases/test_ini8.py::test_x"
    ]
    assert nodeids.bare_file_idiom_violations(kwargs_plain) == []
    dynamic = _write_module(
        tmp_path,
        "test_ini9.py",
        "def test_x(): pass\nglobals().__init__(d)\n",
    )
    assert nodeids.ast_test_ids(dynamic, "testcases/test_ini9.py") == [
        "testcases/test_ini9.py::test_x"
    ]
    assert nodeids.bare_file_idiom_violations(dynamic) == [
        "line 2: dynamic namespace update via `__init__`"
    ]
    bare = _write_module(
        tmp_path,
        "test_ini10.py",
        "def test_x(): pass\nglobals().__init__()\n",
    )
    assert nodeids.ast_test_ids(bare, "testcases/test_ini10.py") == [
        "testcases/test_ini10.py::test_x"
    ]
    assert nodeids.bare_file_idiom_violations(bare) == []
    super_silent = _write_module(
        tmp_path,
        "test_ini11.py",
        "class Helper:\n    def __init__(self):\n        super().__init__()\ndef test_x(): pass\n",
    )
    assert nodeids.ast_test_ids(super_silent, "testcases/test_ini11.py") == [
        "testcases/test_ini11.py::test_x"
    ]
    assert nodeids.bare_file_idiom_violations(super_silent) == []
    local = _write_module(
        tmp_path,
        "test_ini12.py",
        "d = {}\nd.__init__({'test_x': None})\ndef test_y(): pass\n",
    )
    assert nodeids.ast_test_ids(local, "testcases/test_ini12.py") == [
        "testcases/test_ini12.py::test_y"
    ]
    assert nodeids.bare_file_idiom_violations(local) == []
    funcbody = _write_module(
        tmp_path,
        "test_ini13.py",
        "def test_fbody(): pass\ndef _setup():\n    globals().__init__({'test_fbody': None})\n",
    )
    assert nodeids.ast_test_ids(funcbody, "testcases/test_ini13.py") == [
        "testcases/test_ini13.py::test_fbody"
    ]
    assert nodeids.bare_file_idiom_violations(funcbody) == [
        "line 3: test-named namespace update via `__init__`"
    ]


def test_ast_ids_skips_never_taken_branches(tmp_path: Path) -> None:
    # Falsy-constant and `typing.TYPE_CHECKING` branches never run
    # (verified: pytest drops the gated defs), so the mirror skips
    # them too -- else phantom. Anything else still over-approximates
    # (miss-safe); no lint arm (mirror and pytest agree).
    zero = _write_module(
        tmp_path, "test_nt1.py", "if 0:\n    def test_zero(): pass\ndef test_x(): pass\n"
    )
    assert nodeids.ast_test_ids(zero, "testcases/test_nt1.py") == ["testcases/test_nt1.py::test_x"]
    assert nodeids.bare_file_idiom_violations(zero) == []
    tcattr = _write_module(
        tmp_path,
        "test_nt2.py",
        "import typing\nif typing.TYPE_CHECKING:\n    def test_tc(): pass\ndef test_x(): pass\n",
    )
    assert nodeids.ast_test_ids(tcattr, "testcases/test_nt2.py") == [
        "testcases/test_nt2.py::test_x"
    ]
    assert nodeids.bare_file_idiom_violations(tcattr) == []
    orelse = _write_module(
        tmp_path,
        "test_nt3.py",
        "if False:\n    def test_dead(): pass\nelse:\n    def test_live(): pass\n",
    )
    assert nodeids.ast_test_ids(orelse, "testcases/test_nt3.py") == [
        "testcases/test_nt3.py::test_live"
    ]
    assert nodeids.bare_file_idiom_violations(orelse) == []


def test_ast_ids_models_unconditional_module_skips(tmp_path: Path) -> None:
    # Skipped tests are removed-from-execution: an unconditional
    # module skip reads as empty (missing → record demanded) instead
    # of backfilling phantoms. Conditional positions (the data-driven
    # `if not AVAILABLE: skip` idiom) over-approximate to collected.
    # No-flag/falsy-flag skips are collection errors (verified loud),
    # so the mirror emits normally there. Lint stays silent on every
    # leg (skip modeling is mirror-owned).
    direct = _write_module(
        tmp_path,
        "test_sk1.py",
        "import pytest\n"
        'pytest.skip("temporarily disabled", allow_module_level=True)\n'
        "def test_x(): pass\n",
    )
    assert nodeids.ast_test_ids(direct, "testcases/test_sk1.py") == []
    assert nodeids.bare_file_idiom_violations(direct) == []
    from_import = _write_module(
        tmp_path,
        "test_sk2.py",
        "from pytest import skip\nskip('x', allow_module_level=True)\ndef test_x(): pass\n",
    )
    assert nodeids.ast_test_ids(from_import, "testcases/test_sk2.py") == []
    assert nodeids.bare_file_idiom_violations(from_import) == []
    in_class = _write_module(
        tmp_path,
        "test_sk3.py",
        "import pytest\n"
        "class TestC:\n"
        "    pytest.skip('x', allow_module_level=True)\n"
        "    def test_x(self): pass\n",
    )
    assert nodeids.ast_test_ids(in_class, "testcases/test_sk3.py") == []
    assert nodeids.bare_file_idiom_violations(in_class) == []
    nested_conditional = _write_module(
        tmp_path,
        "test_sk4.py",
        "import pytest\n"
        "if not AVAILABLE:\n"
        "    pytest.skip('need data', allow_module_level=True)\n"
        "def test_x(): pass\n",
    )
    assert nodeids.ast_test_ids(nested_conditional, "testcases/test_sk4.py") == [
        "testcases/test_sk4.py::test_x"
    ]
    assert nodeids.bare_file_idiom_violations(nested_conditional) == []
    no_flag = _write_module(
        tmp_path,
        "test_sk5.py",
        "import pytest\npytest.skip('x')\ndef test_x(): pass\n",
    )
    assert nodeids.ast_test_ids(no_flag, "testcases/test_sk5.py") == [
        "testcases/test_sk5.py::test_x"
    ]
    assert nodeids.bare_file_idiom_violations(no_flag) == []
    falsy_flag = _write_module(
        tmp_path,
        "test_sk6.py",
        "import pytest\npytest.skip('x', allow_module_level=False)\ndef test_x(): pass\n",
    )
    assert nodeids.ast_test_ids(falsy_flag, "testcases/test_sk6.py") == [
        "testcases/test_sk6.py::test_x"
    ]
    assert nodeids.bare_file_idiom_violations(falsy_flag) == []
    in_func = _write_module(
        tmp_path,
        "test_sk7.py",
        "import pytest\ndef test_x():\n    pytest.skip('runtime')\n",
    )
    assert nodeids.ast_test_ids(in_func, "testcases/test_sk7.py") == [
        "testcases/test_sk7.py::test_x"
    ]
    assert nodeids.bare_file_idiom_violations(in_func) == []
    aliased = _write_module(
        tmp_path,
        "test_sk8.py",
        "import pytest as pt\npt.skip('x', allow_module_level=True)\ndef test_x(): pass\n",
    )
    # Residual: aliased roots unmodeled (nobody aliases a skip call;
    # the expected-bare pin catches a resulting bare file anyway).
    assert nodeids.ast_test_ids(aliased, "testcases/test_sk8.py") == [
        "testcases/test_sk8.py::test_x"
    ]
    assert nodeids.bare_file_idiom_violations(aliased) == []
    deco_skip = _write_module(
        tmp_path,
        "test_sk9.py",
        "import pytest\n"
        "@pytest.skip('x', allow_module_level=True)\n"
        "def test_gone(): pass\n"
        "def test_x(): pass\n",
    )
    assert nodeids.ast_test_ids(deco_skip, "testcases/test_sk9.py") == []
    assert nodeids.bare_file_idiom_violations(deco_skip) == []
    deco_skip_class = _write_module(
        tmp_path,
        "test_sk10.py",
        "import pytest\n"
        "@pytest.skip('x', allow_module_level=True)\n"
        "class Helper:\n"
        "    pass\n"
        "def test_x(): pass\n",
    )
    assert nodeids.ast_test_ids(deco_skip_class, "testcases/test_sk10.py") == []
    assert nodeids.bare_file_idiom_violations(deco_skip_class) == []
    deco_skip_noflag = _write_module(
        tmp_path,
        "test_sk11.py",
        "import pytest\n@pytest.skip('x')\ndef test_gone(): pass\ndef test_x(): pass\n",
    )
    # No-flag decorator skip is a collection ERROR (verified loud).
    assert sorted(nodeids.ast_test_ids(deco_skip_noflag, "testcases/test_sk11.py")) == [
        "testcases/test_sk11.py::test_gone",
        "testcases/test_sk11.py::test_x",
    ]
    assert nodeids.bare_file_idiom_violations(deco_skip_noflag) == []
    deco_mark = _write_module(
        tmp_path,
        "test_sk12.py",
        "import pytest\n@pytest.mark.skip(reason='x')\ndef test_gone(): pass\ndef test_x(): pass\n",
    )
    # Skip marks don't uncollect (verified): mirror emits normally.
    assert sorted(nodeids.ast_test_ids(deco_mark, "testcases/test_sk12.py")) == [
        "testcases/test_sk12.py::test_gone",
        "testcases/test_sk12.py::test_x",
    ]
    assert nodeids.bare_file_idiom_violations(deco_mark) == []
    deco_isko = _write_module(
        tmp_path,
        "test_sk13.py",
        "import pytest\n@pytest.importorskip('definitely_missing_module_xyz')\n"
        "def test_gone(): pass\ndef test_x(): pass\n",
    )
    assert nodeids.ast_test_ids(deco_isko, "testcases/test_sk13.py") == []
    assert nodeids.bare_file_idiom_violations(deco_isko) == []


def test_ast_ids_models_importorskip_availability(tmp_path: Path) -> None:
    # `pytest.importorskip` of a missing (or too-old) dependency skips
    # the module (verified): the mirror reads it as empty via
    # find_spec (no import executed), versions via importlib.metadata.
    # Anything unknowable over-approximates to collected (miss-safe).
    missing = _write_module(
        tmp_path,
        "test_is1.py",
        "import pytest\npytest.importorskip('definitely_missing_module_xyz')\ndef test_x(): pass\n",
    )
    assert nodeids.ast_test_ids(missing, "testcases/test_is1.py") == []
    assert nodeids.bare_file_idiom_violations(missing) == []
    present = _write_module(
        tmp_path,
        "test_is2.py",
        "import pytest\npytest.importorskip('sys')\ndef test_x(): pass\n",
    )
    assert nodeids.ast_test_ids(present, "testcases/test_is2.py") == [
        "testcases/test_is2.py::test_x"
    ]
    assert nodeids.bare_file_idiom_violations(present) == []
    version_low = _write_module(
        tmp_path,
        "test_is3.py",
        "import pytest\npytest.importorskip('pytest', minversion='9999')\ndef test_x(): pass\n",
    )
    assert nodeids.ast_test_ids(version_low, "testcases/test_is3.py") == []
    assert nodeids.bare_file_idiom_violations(version_low) == []
    version_ok = _write_module(
        tmp_path,
        "test_is4.py",
        "import pytest\npytest.importorskip('pytest', minversion='1')\ndef test_x(): pass\n",
    )
    assert nodeids.ast_test_ids(version_ok, "testcases/test_is4.py") == [
        "testcases/test_is4.py::test_x"
    ]
    assert nodeids.bare_file_idiom_violations(version_ok) == []
    unparseable_want = _write_module(
        tmp_path,
        "test_is5.py",
        "import pytest\npytest.importorskip('pytest', minversion='>=1')\ndef test_x(): pass\n",
    )
    assert nodeids.ast_test_ids(unparseable_want, "testcases/test_is5.py") == [
        "testcases/test_is5.py::test_x"
    ]
    assert nodeids.bare_file_idiom_violations(unparseable_want) == []
    dynamic_name = _write_module(
        tmp_path,
        "test_is6.py",
        "import pytest\npytest.importorskip(MODNAME)\ndef test_x(): pass\n",
    )
    assert nodeids.ast_test_ids(dynamic_name, "testcases/test_is6.py") == [
        "testcases/test_is6.py::test_x"
    ]
    assert nodeids.bare_file_idiom_violations(dynamic_name) == []
    nested_conditional = _write_module(
        tmp_path,
        "test_is7.py",
        "import pytest\nif COND:\n    pytest.importorskip('definitely_missing_module_xyz')\n"
        "def test_x(): pass\n",
    )
    assert nodeids.ast_test_ids(nested_conditional, "testcases/test_is7.py") == [
        "testcases/test_is7.py::test_x"
    ]
    assert nodeids.bare_file_idiom_violations(nested_conditional) == []


def test_conftest_collection_ignores_flags_ignores(tmp_path: Path) -> None:
    # Collection ignores shrink collection outside the guard's model
    # (an ignored file goes bare and the supplement backfills
    # phantoms), so any occurrence flags: bindings, mutations, and
    # hooks, for both names.
    assign = tmp_path / "conftest.py"
    assign.write_text('collect_ignore = ["test_victim.py"]\n', encoding="utf-8")
    assert nodeids.conftest_collection_ignores(assign) == [
        "line 1: `collect_ignore` binding (collection ignores are forbidden)"
    ]
    glob = tmp_path / "conftest_glob.py"
    glob.write_text('collect_ignore_glob = ["test_*slow.py"]\n', encoding="utf-8")
    assert nodeids.conftest_collection_ignores(glob) == [
        "line 1: `collect_ignore_glob` binding (collection ignores are forbidden)"
    ]
    append = tmp_path / "conftest_append.py"
    append.write_text("collect_ignore.append('test_victim.py')\n", encoding="utf-8")
    assert nodeids.conftest_collection_ignores(append) == [
        "line 1: `collect_ignore` mutation via `append` (collection ignores are forbidden)"
    ]
    hook = tmp_path / "conftest_hook.py"
    hook.write_text(
        "def pytest_ignore_collect(collection_path, config):\n    return True\n", encoding="utf-8"
    )
    assert nodeids.conftest_collection_ignores(hook) == [
        "line 1: `pytest_ignore_collect` hook (collection ignores are forbidden)"
    ]
    clean = tmp_path / "conftest_clean.py"
    clean.write_text("import pytest\n\n\ndef helper():\n    return 1\n", encoding="utf-8")
    assert nodeids.conftest_collection_ignores(clean) == []
    hook_alias = tmp_path / "conftest_alias.py"
    hook_alias.write_text("pytest_ignore_collect = lambda *a, **k: True\n", encoding="utf-8")
    assert nodeids.conftest_collection_ignores(hook_alias) == [
        "line 1: `pytest_ignore_collect` hook (collection ignores are forbidden)"
    ]
    plugins = tmp_path / "conftest_plugins.py"
    plugins.write_text('pytest_plugins = ["plug"]\n', encoding="utf-8")
    assert nodeids.conftest_collection_ignores(plugins) == [
        "line 1: `pytest_plugins` binding (plugin hooks can shrink collection)"
    ]
    subscript = tmp_path / "conftest_sub.py"
    subscript.write_text("globals()['collect_ignore'] = ['test_victim.py']\n", encoding="utf-8")
    assert nodeids.conftest_collection_ignores(subscript) == [
        "line 1: `collect_ignore` subscript write (collection ignores are forbidden)"
    ]
    attr_write = tmp_path / "conftest_attr.py"
    attr_write.write_text(
        "import sys\nsys.modules[__name__].collect_ignore = ['test_victim.py']\n",
        encoding="utf-8",
    )
    assert nodeids.conftest_collection_ignores(attr_write) == [
        "line 2: `collect_ignore` attribute write (collection ignores are forbidden)"
    ]
    dynamic = tmp_path / "conftest_exec.py"
    dynamic.write_text('exec("collect_ignore = []")\n', encoding="utf-8")
    assert nodeids.conftest_collection_ignores(dynamic) == [
        "line 1: dynamic `exec` call (may install collection ignores)"
    ]
    installer = tmp_path / "conftest_setattr.py"
    installer.write_text(
        "import sys\nsetattr(sys.modules[__name__], 'collect_ignore', [])\n", encoding="utf-8"
    )
    assert nodeids.conftest_collection_ignores(installer) == [
        "line 2: `collect_ignore` installation via `setattr` (collection ignores are forbidden)"
    ]
    for_target = tmp_path / "conftest_for.py"
    for_target.write_text("for collect_ignore in [[]]:\n    pass\n", encoding="utf-8")
    assert nodeids.conftest_collection_ignores(for_target) == [
        "line 1: `collect_ignore` binding (collection ignores are forbidden)"
    ]
    with_target = tmp_path / "conftest_with.py"
    with_target.write_text("with ctx() as collect_ignore:\n    pass\n", encoding="utf-8")
    assert nodeids.conftest_collection_ignores(with_target) == [
        "line 1: `collect_ignore` binding (collection ignores are forbidden)"
    ]
    match_target = tmp_path / "conftest_match.py"
    match_target.write_text(
        "match v:\n    case [collect_ignore]:\n        pass\n", encoding="utf-8"
    )
    assert nodeids.conftest_collection_ignores(match_target) == [
        "line 1: `collect_ignore` binding (collection ignores are forbidden)"
    ]
    walrus_target = tmp_path / "conftest_walrus.py"
    walrus_target.write_text("if (collect_ignore := []):\n    pass\n", encoding="utf-8")
    assert nodeids.conftest_collection_ignores(walrus_target) == [
        "line 1: `collect_ignore` binding (collection ignores are forbidden)"
    ]
    import_target = tmp_path / "conftest_import.py"
    import_target.write_text("from x import y as collect_ignore\n", encoding="utf-8")
    assert nodeids.conftest_collection_ignores(import_target) == [
        "line 1: `collect_ignore` binding (collection ignores are forbidden)"
    ]
    global_decl = tmp_path / "conftest_global.py"
    global_decl.write_text("def f():\n    global collect_ignore\n", encoding="utf-8")
    assert nodeids.conftest_collection_ignores(global_decl) == [
        "line 2: `collect_ignore` global declaration (collection ignores are forbidden)"
    ]
    funcbody_local = tmp_path / "conftest_local.py"
    funcbody_local.write_text("def f():\n    collect_ignore = []\n", encoding="utf-8")
    assert nodeids.conftest_collection_ignores(funcbody_local) == []
    vars_subscript = tmp_path / "conftest_vars.py"
    vars_subscript.write_text("vars(m)['collect_ignore'] = ['test_victim.py']\n", encoding="utf-8")
    assert nodeids.conftest_collection_ignores(vars_subscript) == [
        "line 1: `collect_ignore` subscript write (collection ignores are forbidden)"
    ]
    dict_subscript = tmp_path / "conftest_dict.py"
    dict_subscript.write_text(
        "m.__dict__['collect_ignore'] = ['test_victim.py']\n", encoding="utf-8"
    )
    assert nodeids.conftest_collection_ignores(dict_subscript) == [
        "line 1: `collect_ignore` subscript write (collection ignores are forbidden)"
    ]
    hook_key = tmp_path / "conftest_hookkey.py"
    hook_key.write_text("globals()['pytest_ignore_collect'] = f\n", encoding="utf-8")
    assert nodeids.conftest_collection_ignores(hook_key) == [
        "line 1: `pytest_ignore_collect` hook (collection ignores are forbidden)"
    ]
    plugins_key = tmp_path / "conftest_plugkey.py"
    plugins_key.write_text("globals()['pytest_plugins'] = ['plug']\n", encoding="utf-8")
    assert nodeids.conftest_collection_ignores(plugins_key) == [
        "line 1: `pytest_plugins` subscript write (plugin hooks can shrink collection)"
    ]
    setattr_hook = tmp_path / "conftest_sahook.py"
    setattr_hook.write_text("setattr(m, 'pytest_ignore_collect', f)\n", encoding="utf-8")
    assert nodeids.conftest_collection_ignores(setattr_hook) == [
        "line 1: `pytest_ignore_collect` hook (collection ignores are forbidden)"
    ]
    setattr_plugins = tmp_path / "conftest_saplug.py"
    setattr_plugins.write_text("setattr(m, 'pytest_plugins', ['plug'])\n", encoding="utf-8")
    assert nodeids.conftest_collection_ignores(setattr_plugins) == [
        "line 1: `pytest_plugins` installation via `setattr` (plugin hooks can shrink collection)"
    ]
    append_attr = tmp_path / "conftest_appattr.py"
    append_attr.write_text("mod.collect_ignore.append('test_victim.py')\n", encoding="utf-8")
    assert nodeids.conftest_collection_ignores(append_attr) == [
        "line 1: `collect_ignore` mutation via `append` (collection ignores are forbidden)"
    ]
    append_plugins = tmp_path / "conftest_appplug.py"
    append_plugins.write_text("pytest_plugins.append('plug')\n", encoding="utf-8")
    assert nodeids.conftest_collection_ignores(append_plugins) == [
        "line 1: `pytest_plugins` mutation via `append` (plugin hooks can shrink collection)"
    ]
    other_key = tmp_path / "conftest_otherkey.py"
    other_key.write_text("globals()['count'] = 0\n", encoding="utf-8")
    assert nodeids.conftest_collection_ignores(other_key) == []
    upd_kwargs = tmp_path / "conftest_upd.py"
    upd_kwargs.write_text("globals().update(collect_ignore=['test_victim.py'])\n", encoding="utf-8")
    assert nodeids.conftest_collection_ignores(upd_kwargs) == [
        "line 1: `collect_ignore` namespace write via `update` (collection ignores are forbidden)"
    ]
    upd_dict = tmp_path / "conftest_upddict.py"
    upd_dict.write_text(
        "globals().update({'collect_ignore': ['test_victim.py']})\n", encoding="utf-8"
    )
    assert nodeids.conftest_collection_ignores(upd_dict) == [
        "line 1: `collect_ignore` namespace write via `update` (collection ignores are forbidden)"
    ]
    upd_dynamic = tmp_path / "conftest_upddyn.py"
    upd_dynamic.write_text("globals().update(d)\n", encoding="utf-8")
    assert nodeids.conftest_collection_ignores(upd_dynamic) == [
        "line 1: dynamic namespace write via `update` (may install collection ignores)"
    ]
    upd_plain = tmp_path / "conftest_updplain.py"
    upd_plain.write_text("globals().update({'count': 0})\n", encoding="utf-8")
    assert nodeids.conftest_collection_ignores(upd_plain) == []
    upd_unbound = tmp_path / "conftest_updunb.py"
    upd_unbound.write_text(
        "dict.update(globals(), collect_ignore=['test_victim.py'])\n", encoding="utf-8"
    )
    assert nodeids.conftest_collection_ignores(upd_unbound) == [
        "line 1: `collect_ignore` namespace write via `update` (collection ignores are forbidden)"
    ]
    upd_bare = tmp_path / "conftest_updbare.py"
    upd_bare.write_text("globals().update()\n", encoding="utf-8")
    assert nodeids.conftest_collection_ignores(upd_bare) == []
    setdef = tmp_path / "conftest_setdef.py"
    setdef.write_text(
        "globals().setdefault('collect_ignore', ['test_victim.py'])\n", encoding="utf-8"
    )
    assert nodeids.conftest_collection_ignores(setdef) == [
        "line 1: `collect_ignore` namespace write via `setdefault`"
        " (collection ignores are forbidden)"
    ]
    setitem_bound = tmp_path / "conftest_setitem.py"
    setitem_bound.write_text(
        "globals().__setitem__('collect_ignore', ['test_victim.py'])\n", encoding="utf-8"
    )
    assert nodeids.conftest_collection_ignores(setitem_bound) == [
        "line 1: `collect_ignore` namespace write via `__setitem__`"
        " (collection ignores are forbidden)"
    ]
    setitem_unbound = tmp_path / "conftest_setitem2.py"
    setitem_unbound.write_text(
        "dict.__setitem__(globals(), 'collect_ignore', ['test_victim.py'])\n", encoding="utf-8"
    )
    assert nodeids.conftest_collection_ignores(setitem_unbound) == [
        "line 1: `collect_ignore` namespace write via `__setitem__`"
        " (collection ignores are forbidden)"
    ]
    ior_call = tmp_path / "conftest_ior.py"
    ior_call.write_text(
        "globals().__ior__({'collect_ignore': ['test_victim.py']})\n", encoding="utf-8"
    )
    assert nodeids.conftest_collection_ignores(ior_call) == [
        "line 1: `collect_ignore` namespace write via `__ior__` (collection ignores are forbidden)"
    ]
    init_call = tmp_path / "conftest_init.py"
    init_call.write_text(
        "globals().__init__(collect_ignore=['test_victim.py'])\n", encoding="utf-8"
    )
    assert nodeids.conftest_collection_ignores(init_call) == [
        "line 1: `collect_ignore` namespace write via `__init__` (collection ignores are forbidden)"
    ]
    dunder_setattr = tmp_path / "conftest_dsa.py"
    dunder_setattr.write_text(
        "mod.__setattr__('collect_ignore', ['test_victim.py'])\n", encoding="utf-8"
    )
    assert nodeids.conftest_collection_ignores(dunder_setattr) == [
        "line 1: `collect_ignore` installation via `__setattr__` (collection ignores are forbidden)"
    ]
    dunder_setattr_unbound = tmp_path / "conftest_dsa2.py"
    dunder_setattr_unbound.write_text(
        "type.__setattr__(mod, 'collect_ignore', ['test_victim.py'])\n", encoding="utf-8"
    )
    assert nodeids.conftest_collection_ignores(dunder_setattr_unbound) == [
        "line 1: `collect_ignore` installation via `__setattr__` (collection ignores are forbidden)"
    ]
    setattr_dynamic = tmp_path / "conftest_sadyn.py"
    setattr_dynamic.write_text("setattr(mod, key, ['test_victim.py'])\n", encoding="utf-8")
    assert nodeids.conftest_collection_ignores(setattr_dynamic) == [
        "line 1: dynamic `setattr` call (may install collection ignores)"
    ]
    setattr_starred = tmp_path / "conftest_sastar.py"
    setattr_starred.write_text("setattr(mod, *pair)\n", encoding="utf-8")
    assert nodeids.conftest_collection_ignores(setattr_starred) == [
        "line 1: dynamic `setattr` call (may install collection ignores)"
    ]
    insert_call = tmp_path / "conftest_insert.py"
    insert_call.write_text("collect_ignore.insert(0, 'test_victim.py')\n", encoding="utf-8")
    assert nodeids.conftest_collection_ignores(insert_call) == [
        "line 1: `collect_ignore` mutation via `insert` (collection ignores are forbidden)"
    ]
    iadd_call = tmp_path / "conftest_iadd.py"
    iadd_call.write_text("collect_ignore.__iadd__(['test_victim.py'])\n", encoding="utf-8")
    assert nodeids.conftest_collection_ignores(iadd_call) == [
        "line 1: `collect_ignore` mutation via `__iadd__` (collection ignores are forbidden)"
    ]
    plugins_update = tmp_path / "conftest_plugupd.py"
    plugins_update.write_text("globals().update(pytest_plugins=['plug'])\n", encoding="utf-8")
    assert nodeids.conftest_collection_ignores(plugins_update) == [
        "line 1: `pytest_plugins` namespace write via `update` (plugin hooks can shrink collection)"
    ]
    hook_update = tmp_path / "conftest_hookupd.py"
    hook_update.write_text("globals().update(pytest_ignore_collect=f)\n", encoding="utf-8")
    assert nodeids.conftest_collection_ignores(hook_update) == [
        "line 1: `pytest_ignore_collect` hook (collection ignores are forbidden)"
    ]
    plain_update = tmp_path / "conftest_plainupd.py"
    plain_update.write_text("d.update(other=1)\n", encoding="utf-8")
    assert nodeids.conftest_collection_ignores(plain_update) == []
    plain_dynamic = tmp_path / "conftest_plaindyn.py"
    plain_dynamic.write_text("base.update(attrs)\n", encoding="utf-8")
    assert nodeids.conftest_collection_ignores(plain_dynamic) == []
    ns_dynamic = tmp_path / "conftest_nsdyn.py"
    ns_dynamic.write_text("globals().update(d)\n", encoding="utf-8")
    assert nodeids.conftest_collection_ignores(ns_dynamic) == [
        "line 1: dynamic namespace write via `update` (may install collection ignores)"
    ]
    unbound_dynamic = tmp_path / "conftest_unbdyn.py"
    unbound_dynamic.write_text("dict.update(ns, d)\n", encoding="utf-8")
    assert nodeids.conftest_collection_ignores(unbound_dynamic) == [
        "line 1: dynamic namespace write via `update` (may install collection ignores)"
    ]
    dynamic_key = tmp_path / "conftest_dynkey.py"
    dynamic_key.write_text("globals().setdefault(key, [])\n", encoding="utf-8")
    assert nodeids.conftest_collection_ignores(dynamic_key) == [
        "line 1: dynamic namespace write via `setdefault` (may install collection ignores)"
    ]
    plain_key = tmp_path / "conftest_plainkey.py"
    plain_key.write_text("globals().setdefault('count', 0)\n", encoding="utf-8")
    assert nodeids.conftest_collection_ignores(plain_key) == []
    getattr_subscript = tmp_path / "conftest_gasub.py"
    getattr_subscript.write_text("globals()['__getattr__'] = fab\n", encoding="utf-8")
    assert nodeids.conftest_collection_ignores(getattr_subscript) == [
        "line 1: `__getattr__` subscript write (may fabricate collection ignores)"
    ]
    getattr_setattr = tmp_path / "conftest_gasa.py"
    getattr_setattr.write_text("setattr(mod, '__getattr__', fab)\n", encoding="utf-8")
    assert nodeids.conftest_collection_ignores(getattr_setattr) == [
        "line 1: `__getattr__` installation via `setattr` (may fabricate collection ignores)"
    ]
    getattr_update = tmp_path / "conftest_gaupd.py"
    getattr_update.write_text("globals().update(__getattr__=fab)\n", encoding="utf-8")
    assert nodeids.conftest_collection_ignores(getattr_update) == [
        "line 1: `__getattr__` namespace write via `update` (may fabricate collection ignores)"
    ]
    getattr_global = tmp_path / "conftest_gaglob.py"
    getattr_global.write_text("def f():\n    global __getattr__\n", encoding="utf-8")
    assert nodeids.conftest_collection_ignores(getattr_global) == [
        "line 2: `__getattr__` global declaration (may fabricate collection ignores)"
    ]
    plugins_attr_write = tmp_path / "conftest_plugattr.py"
    plugins_attr_write.write_text(
        "sys.modules[__name__].pytest_plugins = ['plug']\n", encoding="utf-8"
    )
    assert nodeids.conftest_collection_ignores(plugins_attr_write) == [
        "line 1: `pytest_plugins` binding (plugin hooks can shrink collection)"
    ]
    for_attr_write = tmp_path / "conftest_forattr.py"
    for_attr_write.write_text(
        "for sys.modules[__name__].collect_ignore in [[...]]:\n    pass\n", encoding="utf-8"
    )
    assert nodeids.conftest_collection_ignores(for_attr_write) == [
        "line 1: `collect_ignore` attribute write (collection ignores are forbidden)"
    ]
    with_attr_write = tmp_path / "conftest_withattr.py"
    with_attr_write.write_text(
        "with ctx() as sys.modules[__name__].collect_ignore:\n    pass\n", encoding="utf-8"
    )
    assert nodeids.conftest_collection_ignores(with_attr_write) == [
        "line 1: `collect_ignore` attribute write (collection ignores are forbidden)"
    ]
    getattr_def = tmp_path / "conftest_getattr.py"
    getattr_def.write_text(
        "def __getattr__(name):\n    return ['test_victim.py']\n", encoding="utf-8"
    )
    assert nodeids.conftest_collection_ignores(getattr_def) == [
        "line 1: module `__getattr__` (may fabricate collection ignores)"
    ]
    getattr_alias = tmp_path / "conftest_getattr2.py"
    getattr_alias.write_text("__getattr__ = lambda name: []\n", encoding="utf-8")
    assert nodeids.conftest_collection_ignores(getattr_alias) == [
        "line 1: module `__getattr__` (may fabricate collection ignores)"
    ]
    getattr_attr = tmp_path / "conftest_getattr3.py"
    getattr_attr.write_text(
        "import sys\nsys.modules[__name__].__getattr__ = fab\n", encoding="utf-8"
    )
    assert nodeids.conftest_collection_ignores(getattr_attr) == [
        "line 2: module `__getattr__` (may fabricate collection ignores)"
    ]
    extend_call = tmp_path / "conftest_extend.py"
    extend_call.write_text("collect_ignore.extend(['test_victim.py'])\n", encoding="utf-8")
    assert nodeids.conftest_collection_ignores(extend_call) == [
        "line 1: `collect_ignore` mutation via `extend` (collection ignores are forbidden)"
    ]
    setdefault_unbound = tmp_path / "conftest_sdfunb.py"
    setdefault_unbound.write_text(
        "dict.setdefault(globals(), 'collect_ignore', ['test_victim.py'])\n", encoding="utf-8"
    )
    assert nodeids.conftest_collection_ignores(setdefault_unbound) == [
        "line 1: `collect_ignore` namespace write via `setdefault`"
        " (collection ignores are forbidden)"
    ]
    ior_unbound = tmp_path / "conftest_iorunb.py"
    ior_unbound.write_text(
        "dict.__ior__(globals(), {'collect_ignore': ['test_victim.py']})\n", encoding="utf-8"
    )
    assert nodeids.conftest_collection_ignores(ior_unbound) == [
        "line 1: `collect_ignore` namespace write via `__ior__` (collection ignores are forbidden)"
    ]
    init_unbound = tmp_path / "conftest_initunb.py"
    init_unbound.write_text(
        "dict.__init__(globals(), collect_ignore=['test_victim.py'])\n", encoding="utf-8"
    )
    assert nodeids.conftest_collection_ignores(init_unbound) == [
        "line 1: `collect_ignore` namespace write via `__init__` (collection ignores are forbidden)"
    ]
    glob_extend = tmp_path / "conftest_globext.py"
    glob_extend.write_text("collect_ignore_glob.extend(['test_*slow.py'])\n", encoding="utf-8")
    assert nodeids.conftest_collection_ignores(glob_extend) == [
        "line 1: `collect_ignore_glob` mutation via `extend` (collection ignores are forbidden)"
    ]
    plugins_insert = tmp_path / "conftest_plugins.py"
    plugins_insert.write_text("pytest_plugins.insert(0, 'plug')\n", encoding="utf-8")
    assert nodeids.conftest_collection_ignores(plugins_insert) == [
        "line 1: `pytest_plugins` mutation via `insert` (plugin hooks can shrink collection)"
    ]
    plugins_iadd = tmp_path / "conftest_plugiadd.py"
    plugins_iadd.write_text("pytest_plugins.__iadd__(['plug'])\n", encoding="utf-8")
    assert nodeids.conftest_collection_ignores(plugins_iadd) == [
        "line 1: `pytest_plugins` mutation via `__iadd__` (plugin hooks can shrink collection)"
    ]


def test_bare_file_idiom_flags_module_sentinel_binds(tmp_path: Path) -> None:
    # Rebinding `TYPE_CHECKING` breaks the mirror's never-taken rule
    # (verified miss: pytest collects the gated def); binding
    # `pytest_plugins` loads plugin modules whose hooks can shrink
    # collection (verified loaded). Both always pathological in a
    # test file: any module-scope bind flags. Class/funcbody binds
    # don't touch module globals (silent); except-as deletes at block
    # end (provably net-nothing, silent).
    rebind = _write_module(
        tmp_path,
        "test_ms1.py",
        "TYPE_CHECKING = True\nif TYPE_CHECKING:\n"
        "    def test_shadowed(): pass\ndef test_x(): pass\n",
    )
    assert nodeids.ast_test_ids(rebind, "testcases/test_ms1.py") == [
        "testcases/test_ms1.py::test_x"
    ]
    assert nodeids.bare_file_idiom_violations(rebind) == [
        "line 1: `TYPE_CHECKING` rebinding (mirror assumes the typing sentinel)"
    ]
    import_alias = _write_module(
        tmp_path,
        "test_ms2.py",
        "import os as TYPE_CHECKING\nif TYPE_CHECKING:\n"
        "    def test_s(): pass\ndef test_x(): pass\n",
    )
    assert nodeids.ast_test_ids(import_alias, "testcases/test_ms2.py") == [
        "testcases/test_ms2.py::test_x"
    ]
    assert nodeids.bare_file_idiom_violations(import_alias) == [
        "line 1: `TYPE_CHECKING` rebinding (mirror assumes the typing sentinel)"
    ]
    attr_mutate = _write_module(
        tmp_path,
        "test_ms3.py",
        "import typing\ntyping.TYPE_CHECKING = True\nif typing.TYPE_CHECKING:\n"
        "    def test_s(): pass\ndef test_x(): pass\n",
    )
    # No live probe (mutating typing would poison the worker
    # process-globally); the write executes, so the sentinel breaks.
    assert nodeids.ast_test_ids(attr_mutate, "testcases/test_ms3.py") == [
        "testcases/test_ms3.py::test_x"
    ]
    assert nodeids.bare_file_idiom_violations(attr_mutate) == [
        "line 2: `TYPE_CHECKING` rebinding (mirror assumes the typing sentinel)"
    ]
    class_attr = _write_module(
        tmp_path,
        "test_ms4.py",
        "class C:\n    TYPE_CHECKING = True\ndef test_x(): pass\n",
    )
    assert nodeids.ast_test_ids(class_attr, "testcases/test_ms4.py") == [
        "testcases/test_ms4.py::test_x"
    ]
    assert nodeids.bare_file_idiom_violations(class_attr) == []
    funcbody_local = _write_module(
        tmp_path,
        "test_ms5.py",
        "def f():\n    TYPE_CHECKING = True\ndef test_x(): pass\n",
    )
    assert nodeids.ast_test_ids(funcbody_local, "testcases/test_ms5.py") == [
        "testcases/test_ms5.py::test_x"
    ]
    assert nodeids.bare_file_idiom_violations(funcbody_local) == []
    except_net_nothing = _write_module(
        tmp_path,
        "test_ms6.py",
        "def test_x(): pass\ntry:\n    pass\nexcept E as TYPE_CHECKING:\n    pass\n",
    )
    assert nodeids.ast_test_ids(except_net_nothing, "testcases/test_ms6.py") == [
        "testcases/test_ms6.py::test_x"
    ]
    assert nodeids.bare_file_idiom_violations(except_net_nothing) == []
    plugins = _write_module(
        tmp_path,
        "test_ms7.py",
        'pytest_plugins = ["plug"]\ndef test_x(): pass\n',
    )
    assert nodeids.ast_test_ids(plugins, "testcases/test_ms7.py") == [
        "testcases/test_ms7.py::test_x"
    ]
    assert nodeids.bare_file_idiom_violations(plugins) == [
        "line 1: `pytest_plugins` binding (plugin hooks can shrink collection)"
    ]
    plugins_import = _write_module(
        tmp_path,
        "test_ms8.py",
        "import x as pytest_plugins\ndef test_x(): pass\n",
    )
    assert nodeids.ast_test_ids(plugins_import, "testcases/test_ms8.py") == [
        "testcases/test_ms8.py::test_x"
    ]
    assert nodeids.bare_file_idiom_violations(plugins_import) == [
        "line 1: `pytest_plugins` binding (plugin hooks can shrink collection)"
    ]
    plugins_attr = _write_module(
        tmp_path,
        "test_ms9.py",
        "mod.pytest_plugins = []\ndef test_x(): pass\n",
    )
    assert nodeids.ast_test_ids(plugins_attr, "testcases/test_ms9.py") == [
        "testcases/test_ms9.py::test_x"
    ]
    # No is_attr gate: a sys.modules-targeted write hits the module.
    assert nodeids.bare_file_idiom_violations(plugins_attr) == [
        "line 1: `pytest_plugins` binding (plugin hooks can shrink collection)"
    ]
    for_attr = _write_module(
        tmp_path,
        "test_ms20.py",
        "for mod.TYPE_CHECKING in [True]:\n    pass\ndef test_x(): pass\n",
    )
    assert nodeids.ast_test_ids(for_attr, "testcases/test_ms20.py") == [
        "testcases/test_ms20.py::test_x"
    ]
    assert nodeids.bare_file_idiom_violations(for_attr) == [
        "line 1: `TYPE_CHECKING` rebinding (mirror assumes the typing sentinel)"
    ]
    with_attr = _write_module(
        tmp_path,
        "test_ms21.py",
        "with ctx() as mod.TYPE_CHECKING:\n    pass\ndef test_x(): pass\n",
    )
    assert nodeids.ast_test_ids(with_attr, "testcases/test_ms21.py") == [
        "testcases/test_ms21.py::test_x"
    ]
    assert nodeids.bare_file_idiom_violations(with_attr) == [
        "line 1: `TYPE_CHECKING` rebinding (mirror assumes the typing sentinel)"
    ]
    legit_tc_import = _write_module(
        tmp_path,
        "test_ms10.py",
        "from typing import TYPE_CHECKING\nif TYPE_CHECKING:\n"
        "    def test_s(): pass\ndef test_x(): pass\n",
    )
    assert nodeids.ast_test_ids(legit_tc_import, "testcases/test_ms10.py") == [
        "testcases/test_ms10.py::test_x"
    ]
    assert nodeids.bare_file_idiom_violations(legit_tc_import) == []
    hostile_tc_alias = _write_module(
        tmp_path,
        "test_ms11.py",
        "from typing import Final as TYPE_CHECKING\nif TYPE_CHECKING:\n"
        "    def test_s(): pass\ndef test_x(): pass\n",
    )
    assert nodeids.ast_test_ids(hostile_tc_alias, "testcases/test_ms11.py") == [
        "testcases/test_ms11.py::test_x"
    ]
    assert nodeids.bare_file_idiom_violations(hostile_tc_alias) == [
        "line 1: `TYPE_CHECKING` rebinding (mirror assumes the typing sentinel)"
    ]
    legit_typing_import = _write_module(
        tmp_path,
        "test_ms12.py",
        "import typing\nif typing.TYPE_CHECKING:\n    def test_s(): pass\ndef test_x(): pass\n",
    )
    assert nodeids.ast_test_ids(legit_typing_import, "testcases/test_ms12.py") == [
        "testcases/test_ms12.py::test_x"
    ]
    assert nodeids.bare_file_idiom_violations(legit_typing_import) == []
    typing_rebind = _write_module(
        tmp_path,
        "test_ms13.py",
        "from types import SimpleNamespace\ntyping = SimpleNamespace(TYPE_CHECKING=True)\n"
        "if typing.TYPE_CHECKING:\n    def test_gated(): pass\ndef test_x(): pass\n",
    )
    assert nodeids.ast_test_ids(typing_rebind, "testcases/test_ms13.py") == [
        "testcases/test_ms13.py::test_x"
    ]
    assert nodeids.bare_file_idiom_violations(typing_rebind) == [
        "line 2: `typing` rebinding (mirror assumes the typing module)"
    ]
    typing_from_import = _write_module(
        tmp_path,
        "test_ms14.py",
        "from os import path as typing\nif typing.TYPE_CHECKING:\n"
        "    def test_s(): pass\ndef test_x(): pass\n",
    )
    assert nodeids.ast_test_ids(typing_from_import, "testcases/test_ms14.py") == [
        "testcases/test_ms14.py::test_x"
    ]
    assert nodeids.bare_file_idiom_violations(typing_from_import) == [
        "line 1: `typing` rebinding (mirror assumes the typing module)"
    ]
    for_target = _write_module(
        tmp_path,
        "test_ms15.py",
        "for TYPE_CHECKING in [True]:\n    pass\ndef test_x(): pass\n",
    )
    assert nodeids.ast_test_ids(for_target, "testcases/test_ms15.py") == [
        "testcases/test_ms15.py::test_x"
    ]
    assert nodeids.bare_file_idiom_violations(for_target) == [
        "line 1: `TYPE_CHECKING` rebinding (mirror assumes the typing sentinel)"
    ]
    with_target = _write_module(
        tmp_path,
        "test_ms16.py",
        "with ctx() as TYPE_CHECKING:\n    pass\ndef test_x(): pass\n",
    )
    assert nodeids.ast_test_ids(with_target, "testcases/test_ms16.py") == [
        "testcases/test_ms16.py::test_x"
    ]
    assert nodeids.bare_file_idiom_violations(with_target) == [
        "line 1: `TYPE_CHECKING` rebinding (mirror assumes the typing sentinel)"
    ]
    match_target = _write_module(
        tmp_path,
        "test_ms17.py",
        "match v:\n    case [TYPE_CHECKING]:\n        pass\ndef test_x(): pass\n",
    )
    assert nodeids.ast_test_ids(match_target, "testcases/test_ms17.py") == [
        "testcases/test_ms17.py::test_x"
    ]
    assert nodeids.bare_file_idiom_violations(match_target) == [
        "line 1: `TYPE_CHECKING` rebinding (mirror assumes the typing sentinel)"
    ]
    walrus_target = _write_module(
        tmp_path,
        "test_ms18.py",
        "if (TYPE_CHECKING := True):\n    pass\ndef test_x(): pass\n",
    )
    assert nodeids.ast_test_ids(walrus_target, "testcases/test_ms18.py") == [
        "testcases/test_ms18.py::test_x"
    ]
    assert nodeids.bare_file_idiom_violations(walrus_target) == [
        "line 1: `TYPE_CHECKING` rebinding (mirror assumes the typing sentinel)"
    ]
    def_target = _write_module(
        tmp_path,
        "test_ms19.py",
        "def TYPE_CHECKING():\n    pass\ndef test_x(): pass\n",
    )
    assert nodeids.ast_test_ids(def_target, "testcases/test_ms19.py") == [
        "testcases/test_ms19.py::test_x"
    ]
    assert nodeids.bare_file_idiom_violations(def_target) == [
        "line 1: `TYPE_CHECKING` rebinding (mirror assumes the typing sentinel)"
    ]


def test_bare_file_idiom_funcbody_dunder_messages(tmp_path: Path) -> None:
    # Funcbody dunder attrs use per-case messages mirroring the binding
    # arms (never the "test-named" label, which neither carries).
    src = _write_module(
        tmp_path,
        "test_fdm.py",
        "class TestC:\n"
        "    def test_x(self): pass\n"
        "def _setup():\n"
        "    TestC.__test__ = True\n"
        "    TestC.__init__ = object.__init__\n"
        "    del TestC.__init__\n",
    )
    violations = nodeids.bare_file_idiom_violations(src)
    assert any("`__test__` flag in function body" in v for v in violations), violations
    assert any("`__init__` rebind in function body" in v for v in violations), violations
    assert any("deleted `__init__` (re-enables collection)" in v for v in violations), violations
    assert not any("test-named function-body" in v for v in violations), violations


def test_bare_file_idiom_subscript_key_ranking(tmp_path: Path) -> None:
    # Dunder > dynamic > test: a test-named constant must never shadow
    # a co-occurring dynamic marker or `__test__`. Every non-plain rank
    # flags: a test-named delete destroys a statically present test
    # (phantom), which would hide a removal in a steady-bare file.
    src = _write_module(
        tmp_path,
        "test_rank.py",
        "del globals()[prefix + 'test__']\n"
        "del globals()[('test_a', '__test__')[i]]\n"
        "del globals()['test_gone']\n"
        "def test_x(): pass\n",
    )
    violations = nodeids.bare_file_idiom_violations(src)
    assert violations == [
        "line 1: dynamic namespace delete via `globals`",
        "line 2: deleted `__test__` flag",
        "line 3: test-named namespace delete via `globals`",
    ]


def test_bare_file_idiom_for_with_init_attributes(tmp_path: Path) -> None:
    src = _write_module(
        tmp_path,
        "test_fwi.py",
        "class TestC:\n"
        "    def test_x(self): pass\n"
        "for TestC.__init__ in [object.__init__]:\n"
        "    pass\n"
        "with ctx() as TestC.__init__:\n"
        "    pass\n"
        "def test_y(): pass\n",
    )
    violations = nodeids.bare_file_idiom_violations(src)
    assert sum("`__init__` rebind" in v for v in violations) == 2, violations


def test_bare_file_idiom_class_init_dynamic_shapes(tmp_path: Path) -> None:
    # Every binding form in class bodies: plain rebind flags, and so do
    # loop/with/match/walrus targets (the mirror sees def/del only).
    src = _write_module(
        tmp_path,
        "test_cid.py",
        "class TestC:\n"
        "    def test_x(self): pass\n"
        "    __init__ = object.__init__\n"
        "class TestD:\n"
        "    def test_y(self): pass\n"
        "    for __init__ in [object.__init__]:\n"
        "        pass\n"
        "    with ctx() as __init__:\n"
        "        pass\n"
        "    match value:\n"
        "        case __init__:\n"
        "            pass\n"
        "    if (__init__ := object.__init__):\n"
        "        pass\n",
    )
    violations = nodeids.bare_file_idiom_violations(src)
    assert sum("`__init__` rebind" in v for v in violations) == 5, violations


def test_bare_file_idiom_attr_assign_init(tmp_path: Path) -> None:
    src = _write_module(
        tmp_path,
        "test_aai.py",
        "class TestC:\n"
        "    def test_x(self): pass\n"
        "TestC.__init__ = object.__init__\n"
        "def test_y(): pass\n",
    )
    violations = nodeids.bare_file_idiom_violations(src)
    assert violations == ["line 3: `__init__` rebind (mirror sees def/del only)"], violations


def test_bare_file_idiom_namespace_receiver_shapes(tmp_path: Path) -> None:
    # `globals(*[])` is `globals()` (verified): starred args must not
    # disqualify the receiver. Dead-arg calls flag harmlessly (broken
    # code, loud anyway).
    src = _write_module(
        tmp_path,
        "test_nsr.py",
        "globals(*[])['test_starred'] = make()\n"
        "globals(x)['test_deadarg'] = make()\n"
        "def test_y(): pass\n",
    )
    violations = nodeids.bare_file_idiom_violations(src)
    assert sum("test-named namespace write" in v for v in violations) == 2, violations


def test_bare_file_idiom_unreferenced_collision_silent(tmp_path: Path) -> None:
    # Same-name classes nobody inherits from: the flat map is never
    # consulted for them, so no violation.
    src = _write_module(
        tmp_path,
        "test_col.py",
        "class Helper:\n"
        "    pass\n"
        "class Outer:\n"
        "    class Helper:\n"
        "        pass\n"
        "    class TestSub:\n"
        "        def test_x(self): pass\n",
    )
    assert nodeids.bare_file_idiom_violations(src) == []


def test_ast_ids_exclude_inherited_init(tmp_path: Path) -> None:
    src = _write_module(
        tmp_path,
        "test_i.py",
        "class Base:\n"
        "    def __init__(self): pass\n"
        "    def test_x(self): pass\n"
        "class TestSub(Base):\n"
        "    def test_y(self): pass\n",
    )
    assert nodeids.ast_test_ids(src, "testcases/test_i.py") == []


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
