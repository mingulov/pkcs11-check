"""Naming-conventions guard: dead planning/review codes stay out of identifiers.

Filenames, test/class/function names, and module constants use domain terms
plus stable public references (QC families, public issue keys). Internal
planning/review codes removed by the 0.3.4 rename must never come back.

Scope is identifiers + filenames ONLY (AST defs + tracked basenames).
Prose (comments, docstrings, finding-key tags such as ``#88R44-*``) keeps
its historical codes and is never inspected here.

Matching is case-insensitive: a revival pasted in any case still flags.
Substring matches are deliberate, not overbroad: any identifier
containing a retired code is suspect until justified (a numerically or
alphabetically suffixed revival such as ``cx11`` or ``batch12`` must
not slip through). Genuine domain terms are allowlisted with rationale
on arrival, same precedent as the v3 prefix below.

Threat model: the retired corpus is snake_case codes in any letter
case, plus zero-padded F-codes and letter-tailed R44 helpers.
camelCase revivals (``test_f7Probe``), lowercase run-ons
(``test_f7probe``, uncoverable without breaking the F2M carve-out),
and digit- or end-terminated ``_r44`` are out of model: camelCase
functions already violate ruff N802, and the rest have no retired
instance. Pre-existing odd shapes (``TestForwardTask<N>``) stay
clean and are a local follow-up, not this guard's target.

Each allowlist entry names a site the rename deliberately left behind;
see the v0.3.4 rename report. Every other match fails.
"""

from __future__ import annotations

import ast
import re
from collections import deque
from collections.abc import Iterator
from pathlib import Path

import pytest

from tests._git_guard import requires_git_tracked_files, tracked_paths

ROOT = Path(__file__).resolve().parents[1]

# (pattern, rationale). Ident patterns run against every def name (tests +
# product testcases); filename patterns against tracked basenames.
IDENT_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    # M4 finding-batch infix (files + test_m4_rNN_ funcs + _m4_ drivers).
    (re.compile(r"_m4_", re.IGNORECASE), "M4 batch infix removed by the 0.3.4 rename"),
    # Bare R-round test prefix (test_r19_..test_r44_, test_r2b3_, ...).
    # Anchored: test_reporting_v3_ / *_rereview1_nN-suffixed names are clean.
    (
        re.compile(r"^test_r\d", re.IGNORECASE),
        "R-round test infix stripped to the slug",
    ),
    # Bare F-code test prefix (test_f1_..test_f13_, underscore right
    # after the digits). Zero padding accepted (test_f07_), matching
    # the filename pattern. Namespaced test_fixround2_f01_ /
    # test_v022fix_f2_ / test_importaudit_f1_ are clean, and so is
    # domain language like test_f2m_curve_parameters (binary-field F2M).
    # Known gap, accepted: a future RSA-exponent test_f4_* matches this
    # shape too, and F4-as-finding vs F4-as-exponent is undecidable by
    # pattern. Allowlist it with rationale when that day comes (same
    # silence-beats-revival precedent as the v3 prefix below).
    (
        re.compile(r"^test_f0*(1[0-3]|[1-9])_", re.IGNORECASE),
        "F-code test prefix namespaced per file",
    ),
    # Bare G-code test prefix. Known gap, accepted: a future BLS test
    # test_g1_* matches too and is undecidable by pattern; allowlist on
    # arrival (v3 precedent).
    (re.compile(r"^test_g\d", re.IGNORECASE), "G-code test prefix namespaced"),
    # Bare A-audit test prefix. No legit test_a<digit>_ shape exists.
    (re.compile(r"^test_a\d", re.IGNORECASE), "A-audit test prefix namespaced"),
    # Bare F-code test class prefix (TestF2*, TestF12*), any case.
    # Exactly the TestF2m* domain family (binary-field F2M, either
    # case) is exempt; every other TestF<digit> spelling flags,
    # including lowercase tails (TestF2foo) and other-digit m-tails
    # (TestF3mOther). Namespaced TestV022Fix* / TestP11C0198_013*
    # are clean.
    (
        re.compile(r"^TestF(?!2m)\d", re.IGNORECASE),
        "F-code test class prefix namespaced",
    ),
    # F2 helper infix. The v022fix_f2_ and task22fix3_f2_ namespaces are
    # the mandated homes for finding-2 tests, so only a bare
    # (non-namespaced) _f2_ is dead. Known gap, accepted: GF(2^m)
    # domain spellings such as test_gf2m_f2_field match too and are
    # undecidable by pattern; allowlist on arrival (v3 precedent).
    (
        re.compile(r"(?<!v022fix)(?<!task22fix3)_f2_", re.IGNORECASE),
        "F2 helper infix moved to _probeid_",
    ),
    # R44 helper infix: underscore or any letter tail (_r44_g* -> _g*,
    # _R44FlakyCloseFile -> _FlakyCloseFile, lowercase-camel too).
    # Other rounds' helpers were out of rename scope. Case is explicit
    # ([rR], [A-Za-z]) rather than IGNORECASE so the tail classes keep
    # their meaning. Digit- or end-terminated _r44 has no retired
    # instance and is out of model.
    (re.compile(r"_[rR]44(_|[A-Za-z])"), "R44 helper infix stripped"),
    # M4 rank infix in case tables.
    (
        re.compile(r"CASES_R\d", re.IGNORECASE),
        "M4 rank case tables renamed to TAILS/etc",
    ),
    (
        re.compile(r"IDS_R\d", re.IGNORECASE),
        "M4 rank case ids renamed to TAILS/etc",
    ),
    # Reporting-v3 probe prefix. Known ambiguity, kept deliberately:
    # a future PKCS#11-v3-domain test (e.g. test_v3_get_interface)
    # matches this shape too; allowlist it with rationale when that
    # day comes (silence beats a missed revival).
    (
        re.compile(r"^test_v3_", re.IGNORECASE),
        "v3 probe prefix moved to reporting_v3",
    ),
    # WAL outage code + CX1 reviewer code (case-insensitive).
    (re.compile(r"^test_o1_", re.IGNORECASE), "WAL O1 code dropped"),
    (re.compile(r"cx1", re.IGNORECASE), "CX1 reviewer code dropped"),
    # Batch/task file-era codes. task\d+_ requires digits-before-underscore
    # so the mandated test_task22fix3_f1_ namespace stays clean (verified:
    # "task22f" has no underscore after the digits, both cases).
    # Pre-existing TestForwardTask<N> classes stay clean under this
    # anchor and are a local follow-up (ledger adjudication pending),
    # not this guard's target.
    (re.compile(r"batch\d", re.IGNORECASE), "batch file-era code"),
    (re.compile(r"task\d+_", re.IGNORECASE), "task file-era code"),
)
# Known gap, documented, not enforced: *_nN (re-review), *_pN (PR64
# point), and *_rN (review-round, 71 occurrences tree-wide) suffixes
# are indistinguishable from legitimate numeric suffixes by pattern;
# they are review-enforced (see the AGENTS.md naming rule).

FILENAME_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    (
        re.compile(r"m4_rank", re.IGNORECASE),
        "M4 pin files renamed to behavioral names",
    ),
    (re.compile(r"_m4_", re.IGNORECASE), "M4 drivers renamed"),
    (
        re.compile(r"rank\d\d", re.IGNORECASE),
        "M4 rank infix removed from filenames",
    ),
    # Unanchored F-code: catches test_f7_/test_f11_/test_f14_ and the
    # _audit_f17_f20_ infix alike. Mandated test_fixround* / test_v022fix*
    # / test_importaudit_* filenames carry no bare _fNN_ infix.
    # Known gap, accepted: GF-domain spellings such as test_gf2_f2_field
    # match too and are undecidable by pattern; allowlist on arrival.
    (re.compile(r"_f\d\d?_", re.IGNORECASE), "F-batch file infix renamed"),
    (
        re.compile(r"^test_r\d", re.IGNORECASE),
        "R-round file infix stripped",
    ),
    # Letter tail like the ident pattern (digit/end out of model).
    (re.compile(r"_[rR]44(_|[A-Za-z])"), "R44 file infix stripped"),
    (re.compile(r"batch\d", re.IGNORECASE), "batch file-era code"),
    (re.compile(r"task\d+_", re.IGNORECASE), "task file-era code"),
    (
        re.compile(r"^test_v3_", re.IGNORECASE),
        "v3 file prefix moved to reporting_v3",
    ),
)

# Basename -> why the dead code above legitimately remains.
FILENAME_ALLOWLIST: dict[str, str] = {
    # R1 mechanical strip keeps the content slug: these pin the R44
    # orphan-plant tails + whole spans, so r44 still describes content.
    "test_r44_tails_pins.py": "R1-mandated strip; r44 names the pinned content",
    "test_r44_wholespan_pins.py": "R1-mandated strip; r44 names the pinned content",
    # Controller decision: batchN mirrors the import-skip-audit execution
    # plan (audit-structural key, not process jargon); conftest keys match
    # these stems. Row map: "Finding-key namespaces" in
    # docs/quality-checks.md. Kept.
    "test_import_skip_xfail_batch1.py": "kept: audit-structural batch key",
    "test_import_skip_xfail_batch2.py": "kept: audit-structural batch key",
    "test_import_skip_xfail_batch3a.py": "kept: audit-structural batch key",
    "test_import_skip_xfail_batch3b.py": "kept: audit-structural batch key",
    "test_import_skip_xfail_batch4.py": "kept: audit-structural batch key",
}

# (relative file, ident) -> why the dead code legitimately remains.
IDENT_ALLOWLIST: dict[tuple[str, str], str] = {
    # Controller decision: non-test R-helpers keep their codes pending
    # per-site adjudication. A mechanical strip was prechecked and FAILS:
    # 1 uninformative stump (_r40_b7_2_strip_snapshots, legal but
    # meaningless) + 13 collision groups (7 same-file: _merged,
    # _patch_sidecar, _plant_lenient_gap x2, _prior, _stage_gap,
    # _stage_retry, _triple, _assert_fail_preempts_skip; 6 against
    # existing names: _winner, _child, _prior x3,
    # _assert_snapshot_fail_record). Follow-up, not this unit.
    (
        "tests/test_call_counters_durability.py",
        "_r44_flaky_close_open",
    ): "deferred: private-helper rename needs per-site adjudication (follow-up)",
    (
        "tests/test_call_counters_durability.py",
        "_r44_f4b_staging_v1",
    ): "deferred: private-helper rename needs per-site adjudication (follow-up)",
    (
        "tests/test_call_counters_durability.py",
        "_r44_f4b_expected",
    ): "deferred: private-helper rename needs per-site adjudication (follow-up)",
    (
        "tests/test_call_counters_durability.py",
        "_r44_c2_staging_v2",
    ): "deferred: private-helper rename needs per-site adjudication (follow-up)",
    (
        "tests/test_call_counters_durability.py",
        "_r44_c2_plant_consumable",
    ): "deferred: private-helper rename needs per-site adjudication (follow-up)",
    (
        "tests/test_call_counters_durability.py",
        "_r44_f3r7_landed_batch",
    ): "deferred: private-helper rename needs per-site adjudication (follow-up)",
    (
        "tests/test_call_counters_durability.py",
        "_r44_f7_strip_orphan_keys",
    ): "deferred: private-helper rename needs per-site adjudication (follow-up)",
    (
        "tests/test_call_counters_durability.py",
        "_r44_ar7_registry_only_content",
    ): "deferred: private-helper rename needs per-site adjudication (follow-up)",
    (
        "tests/test_call_counters_durability.py",
        "_r44_ar7_lost_for",
    ): "deferred: private-helper rename needs per-site adjudication (follow-up)",
    (
        "tests/test_call_counters_durability.py",
        "_r44_ar7_colliders",
    ): "deferred: private-helper rename needs per-site adjudication (follow-up)",
    (
        "tests/test_call_counters_durability.py",
        "_r44_ar16_collision_pair",
    ): "deferred: private-helper rename needs per-site adjudication (follow-up)",
    (
        "tests/test_call_counters_durability.py",
        "_r44_ar17_renamed_sidecar_pair",
    ): "deferred: private-helper rename needs per-site adjudication (follow-up)",
    (
        "tests/test_call_counters_durability.py",
        "_plant_r44_absent_setup",
    ): "deferred: private-helper rename needs per-site adjudication (follow-up)",
    (
        "tests/test_call_counters_durability.py",
        "_plant_r44_absent_orphan",
    ): "deferred: private-helper rename needs per-site adjudication (follow-up)",
    # Same deferral: helper-shape codes outside the test-func rules.
    (
        "tests/test_call_counters_child.py",
        "_set_f2_env",
    ): "deferred: helper-shape code, per-site adjudication pending",
    (
        "tests/test_call_counters_durability.py",
        "_r43_f2_rewrite_live_unit",
    ): "deferred: R-round helper, per-site adjudication pending",
    # R4-mandated slug keeps its batch-3b milestone reference; trimming it
    # would exceed the mechanical aN rule.
    (
        "tests/test_import_skip_xfail_batch3a.py",
        "test_importaudit_a9_ec_private_import_broad_reject_xfails_after_batch3b",
    ): "kept: slug cites the batch-3b conversion milestone",
}


def _tracked_test_files() -> list[Path]:
    return [
        path
        for path in tracked_paths(ROOT, "*.py")
        if path.relative_to(ROOT).as_posix().startswith(("tests/", "src/pkcs11_check/testcases/"))
    ]


# Names come from statements. Apart from statements themselves, only exception
# handlers and match cases can carry nested statement suites; the test
# below re-derives that from the running interpreter's grammar.
_SUITE_NODES = (ast.stmt, ast.ExceptHandler, ast.match_case)


def _def_names(tree: ast.AST) -> list[str]:
    names: list[str] = []
    # Preserve ast.walk's breadth-first order among the nodes we inspect.
    pending = deque([tree])
    while pending:
        node = pending.popleft()
        pending.extend(
            child for child in ast.iter_child_nodes(node) if isinstance(child, _SUITE_NODES)
        )
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            names.append(node.name)
        elif isinstance(node, ast.Assign):
            for target in node.targets:
                if isinstance(target, ast.Name) and target.id.isupper():
                    names.append(target.id)
        elif isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name):
            if node.target.id.isupper():
                names.append(node.target.id)
    return names


def _check_allowlist_hygiene(violations: list[str]) -> None:
    """Every allowlist entry must still exist (no stale exemptions)."""
    for base in FILENAME_ALLOWLIST:
        if not (ROOT / "tests" / base).exists():
            violations.append(f"stale filename allowlist: {base}")
    by_file: dict[str, set[str]] = {}
    for rel, name in IDENT_ALLOWLIST:
        by_file.setdefault(rel, set()).add(name)
    for rel, names in by_file.items():
        path = ROOT / rel
        if not path.exists():
            violations.append(f"stale ident allowlist file: {rel}")
            continue
        defined = set(_def_names(ast.parse(path.read_text(encoding="utf-8"))))
        for name in sorted(names - defined):
            violations.append(f"stale ident allowlist: {rel}::{name}")


@pytest.mark.timeout(300)
@requires_git_tracked_files
def test_no_dead_naming_codes() -> None:
    violations: list[str] = []
    for path in _tracked_test_files():
        rel = path.relative_to(ROOT).as_posix()
        base = path.name
        if rel.removeprefix("tests/") not in FILENAME_ALLOWLIST:
            for pat, _why in FILENAME_PATTERNS:
                if pat.search(base):
                    violations.append(f"{rel}: filename matches {pat.pattern!r}")
                    break
        try:
            tree = ast.parse(path.read_text(encoding="utf-8"))
        except SyntaxError as exc:
            violations.append(f"{rel}: unparseable ({exc})")
            continue
        for name in _def_names(tree):
            if (rel, name) in IDENT_ALLOWLIST:
                continue
            for pat, _why in IDENT_PATTERNS:
                if pat.search(name):
                    violations.append(f"{rel}::{name} matches {pat.pattern!r}")
                    break
    _check_allowlist_hygiene(violations)
    assert violations == [], "\n".join(sorted(violations))


# Adjudicated pattern boundaries (tier-2 review): dead samples MUST match
# at least one pattern of their kind; clean samples MUST match none.
# Pure pattern checks, no tree scan, so this runs anywhere (incl. the
# source-archive runs where the tracked-files guard above skips).
_DEAD_IDENTS = (
    "_m4_x942_pin_drive",
    "test_r19_probe",
    "test_r44_g1_probe",
    "test_f7_probe",
    "test_f12_probe",
    "test_f07_probe",
    "test_F07_probe",
    "test_g2_checks_cleanup",
    "test_a9_probe",
    "TestF2Foo",
    "TestF12Bar",
    "TestF2foo",
    "Testf2foo",
    "TestF3mOther",
    "helper_f2_probe",
    "_R44FlakyCloseFile",
    "_r44flakyCloseFile",
    "_R44flakyCloseFile",
    "_r44_flaky_close_open",
    "CASES_R7",
    "IDS_R8",
    "test_v3_probe",
    "test_o1_probe",
    "test_cx1_probe",
    "test_cx11_probe",
    "batch3_probe",
    "batch12_probe",
    "task8_probe",
    "task88_probe",
    "TASK8_SPEC_FIX_PATTERNS",
    "test_F7_probe",
    "test_G2_probe",
    "test_A9_probe",
    "helper_F2_probe",
    "_M4_x942_pin_drive",
    "test_V3_probe",
    "Batch3_probe",
)
_CLEAN_IDENTS = (
    "test_fixround2_f01_probe",
    "test_v022fix_f2_probe",
    "test_importaudit_f1_probe",
    "test_f2m_curve_parameters",
    "test_task22fix3_f1_probe",
    "test_reporting_v3_probe",
    "TestV022FixProbe",
    "TestP11C0198_013Probe",
    "TestF2mCurves",
    "TestF2MFields",
    "_probeid_probe",
    "_g6b_earn_sidecar_digest",
    "_FlakyCloseFile",
    "test_pqc_sig_shape_family_keyed_lengths_rereview1_n3",
    "v022fix_f2_probe",
    "task22fix3_f2_probe",
    "test_importaudit_a9_probe",
)
_DEAD_FILES = (
    "test_m4_rank07_slug_pins.py",
    "_m4_x942_pin_drive.py",
    "test_f7_probe.py",
    "test_audit_f17_f20_goldens.py",
    "test_r19_probe.py",
    "test_r44_probe.py",
    "test_r44flaky_pins.py",
    "test_import_skip_xfail_batch9.py",
    "test_task8_probe.py",
    "test_v3_probe.py",
    "test_F7_probe.py",
    "test_R19_probe.py",
    "test_Task8_probe.py",
    "test_V3_probe.py",
    "test_audit_F17_F20_goldens.py",
)
_CLEAN_FILES = (
    "test_attribute_access_probe.py",
    "test_fixround2_probe.py",
    "test_v022fix_probe.py",
    "test_importaudit_probe.py",
    "test_reporting_v3_probe.py",
    "test_task22fix3_probe.py",
    "test_probeid_probe.py",
    "_x942_pin_drive.py",
    "test_object_policy_effect_contract.py",
)


def test_guard_patterns_pin_boundaries() -> None:
    failures: list[str] = []
    for name in _DEAD_IDENTS:
        if not any(pat.search(name) for pat, _ in IDENT_PATTERNS):
            failures.append(f"dead ident not caught: {name}")
    for name in _CLEAN_IDENTS:
        hits = [pat.pattern for pat, _ in IDENT_PATTERNS if pat.search(name)]
        if hits:
            failures.append(f"clean ident flagged: {name} by {hits}")
    for base in _DEAD_FILES:
        if not any(pat.search(base) for pat, _ in FILENAME_PATTERNS):
            failures.append(f"dead filename not caught: {base}")
    for base in _CLEAN_FILES:
        hits = [pat.pattern for pat, _ in FILENAME_PATTERNS if pat.search(base)]
        if hits:
            failures.append(f"clean filename flagged: {base} by {hits}")
    assert failures == [], "\n".join(sorted(failures))


def test_definition_scan_keeps_statement_order_without_visiting_expressions(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    tree = ast.parse("""
TOP = lower(concatenate([1, 2]))
if condition:
    def first(): pass
else:
    def fallback(): pass
with example():
    MARK: int = 2
try:
    use(TOP)
except* ExampleError:
    RECOVERED = True
match choice:
    case 1:
        class Choice:
            CLASS_NOTE = 'one'
async def outer():
    def nested(): pass
def plain():
    def inner(): pass
    class Local:
        def method(self):
            def helper(): pass
""")
    seen: list[ast.AST] = []
    actual = ast.iter_child_nodes

    def observe(node: ast.AST) -> Iterator[ast.AST]:
        seen.append(node)
        return actual(node)

    monkeypatch.setattr(ast, "iter_child_nodes", observe)
    assert _def_names(tree) == [
        "TOP",
        "outer",
        "plain",
        "first",
        "fallback",
        "MARK",
        "nested",
        "inner",
        "Local",
        "RECOVERED",
        "Choice",
        "method",
        "CLASS_NOTE",
        "helper",
    ]
    assert seen
    assert not any(isinstance(node, ast.expr) for node in seen)


def test_every_node_type_that_can_hold_a_statement_is_walked() -> None:
    """A new grammar node with a statement suite must not be pruned silently."""
    # Node docstrings are the grammar: "If(expr test, stmt* body, stmt* orelse)".
    fields: dict[str, set[str]] = {}
    for name, node in vars(ast).items():
        if not (isinstance(node, type) and issubclass(node, ast.AST) and node.__name__ == name):
            continue
        signature = re.fullmatch(rf"{name}\((.*)\)", node.__doc__ or "", re.DOTALL)
        if signature is None:
            continue
        kind = node.__mro__[1]
        owner = name if kind is ast.AST else kind.__name__
        fields.setdefault(owner, set()).update(
            field.split()[0].rstrip("*?") for field in signature[1].split(",") if field.strip()
        )
    holders = {"stmt"}
    while grown := {owner for owner, used in fields.items() if used & holders} - holders:
        holders |= grown
    # ``mod`` is the root the walk starts from.
    assert holders == {"mod", "stmt", "excepthandler", "match_case"}
    for holder in holders - {"mod"}:
        kind = getattr(ast, holder)
        members = kind.__subclasses__() or [kind]
        assert all(issubclass(member, _SUITE_NODES) for member in members), holder
