"""Naming-conventions guard: dead planning/review codes stay out of identifiers.

Filenames, test/class/function names, and module constants use domain terms
plus stable public references (QC families, public issue keys). Internal
planning/review codes removed by the 0.3.4 rename must never come back.

Scope is identifiers + filenames ONLY (AST defs + tracked basenames).
Prose (comments, docstrings, finding-key tags such as ``#88R44-*``) keeps
its historical codes and is never inspected here.

Each allowlist entry names a site the rename deliberately left behind;
see the v0.3.4 rename report. Every other match fails.
"""

from __future__ import annotations

import ast
import re
import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]

# (pattern, rationale). Ident patterns run against every def name (tests +
# product testcases); filename patterns against tracked basenames.
IDENT_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    # M4 finding-batch infix (files + test_m4_rNN_ funcs + _m4_ drivers).
    (re.compile(r"_m4_"), "M4 batch infix removed by the 0.3.4 rename"),
    # Bare R-round test prefix (test_r19_..test_r44_, test_r2b3_, ...).
    # Anchored: test_reporting_v3_ / test_rereview1-holding names are clean.
    (re.compile(r"^test_r\d"), "R-round test infix stripped to the slug"),
    # Bare F-code test prefix (test_f1_..test_f13_). Anchored: namespaced
    # test_fixround2_f01_ / test_v022fix_f2_ / test_importaudit_f1_ are clean.
    (re.compile(r"^test_f\d"), "F-code test prefix namespaced per file"),
    # Bare F-code test class prefix (TestF2*, TestF12*). Namespaced
    # TestV022Fix* / TestP11C0198_013* are clean.
    (re.compile(r"^TestF\d"), "F-code test class prefix namespaced"),
    # F2 helper infix. The v022fix_f2_ namespace is the mandated home for
    # finding-2 tests, so only a bare (non-namespaced) _f2_ is dead.
    (re.compile(r"(?<!v022fix)_f2_"), "F2 helper infix moved to _probeid_"),
    # R44 helper infix (case-insensitive: _r44_g* -> _g*, _R44FlakyCloseFile
    # -> _FlakyCloseFile). Other rounds' helpers were out of rename scope.
    (re.compile(r"_r44_", re.IGNORECASE), "R44 helper infix stripped"),
    # M4 rank infix in case tables.
    (re.compile(r"CASES_R\d"), "M4 rank case tables renamed to TAILS/etc"),
    (re.compile(r"IDS_R\d"), "M4 rank case ids renamed to TAILS/etc"),
    # Reporting-v3 probe prefix.
    (re.compile(r"^test_v3_"), "v3 probe prefix moved to reporting_v3"),
    # WAL outage code + CX1 reviewer code (case-insensitive).
    (re.compile(r"^test_o1_", re.IGNORECASE), "WAL O1 code dropped"),
    (re.compile(r"cx1", re.IGNORECASE), "CX1 reviewer code dropped"),
    # Batch/task file-era codes. task\\d+_ requires digits-before-underscore
    # so the mandated test_task22fix3_f1_ namespace stays clean.
    (re.compile(r"batch\d"), "batch file-era code"),
    (re.compile(r"task\d+_"), "task file-era code"),
)

FILENAME_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"m4_rank"), "M4 pin files renamed to behavioral names"),
    (re.compile(r"_m4_"), "M4 drivers renamed"),
    (re.compile(r"rank\d\d"), "M4 rank infix removed from filenames"),
    # Unanchored F-code: catches test_f7_/test_f11_/test_f14_ and the
    # _audit_f17_f20_ infix alike. Mandated test_fixround* / test_v022fix*
    # / test_importaudit_* filenames carry no bare _fNN_ infix.
    (re.compile(r"_f\d\d?_"), "F-batch file infix renamed"),
    (re.compile(r"^test_r\d"), "R-round file infix stripped"),
    (re.compile(r"_r44_", re.IGNORECASE), "R44 file infix stripped"),
    (re.compile(r"batch\d"), "batch file-era code"),
    (re.compile(r"task\d+_"), "task file-era code"),
    (re.compile(r"^test_v3_"), "v3 file prefix moved to reporting_v3"),
)

# Basename -> why the dead code above legitimately remains.
FILENAME_ALLOWLIST: dict[str, str] = {
    # R1 mechanical strip keeps the content slug: these pin the R44
    # orphan-plant tails + whole spans, so r44 still describes content.
    "test_r44_tails_pins.py": "R1-mandated strip; r44 names the pinned content",
    "test_r44_wholespan_pins.py": "R1-mandated strip; r44 names the pinned content",
    # R1 STOP+report: F11 stem ambiguous (quality_audit vs observability).
    "test_f11_evidence_extraction.py": "deferred: F11 target unconfirmed",
    "test_f11_quality_audit.py": "deferred: F11 target unconfirmed",
    "test_f11_quality_extract_wiring.py": "deferred: F11 target unconfirmed",
    "test_f11_quality_merge.py": "deferred: F11 target unconfirmed",
    "test_f11_quality_render.py": "deferred: F11 target unconfirmed",
    # R1 STOP+report: batch file targets unknown (no table row); stripping
    # the batch infix collides 5 files onto one name.
    "test_import_skip_xfail_batch1.py": "deferred: batch target unknown",
    "test_import_skip_xfail_batch2.py": "deferred: batch target unknown",
    "test_import_skip_xfail_batch3a.py": "deferred: batch target unknown",
    "test_import_skip_xfail_batch3b.py": "deferred: batch target unknown",
    "test_import_skip_xfail_batch4.py": "deferred: batch target unknown",
    # R1 STOP+report: singles with no table row.
    "test_f14_timeout_unresolved_routing.py": "deferred: single, target unknown",
    "test_audit_f17_f20_goldens.py": "deferred: single, target unknown",
}

# (relative file, ident) -> why the dead code legitimately remains.
IDENT_ALLOWLIST: dict[tuple[str, str], str] = {
    # R0 STOP: f6a/f6b slugs coincide; stripping both collides.
    (
        "tests/test_call_counters_durability.py",
        "test_r43_f6a_hold_clears_after_correction",
    ): "deferred: strip collides with the f6b twin",
    (
        "tests/test_call_counters_durability.py",
        "test_r43_f6b_hold_clears_after_correction",
    ): "deferred: strip collides with the f6a twin",
    # R4 STOP: token_admin rule names F1 only; F2/F3 unruled.
    (
        "tests/test_token_admin_contract.py",
        "test_f2_trace_skip_reason_reports_setup_failure_regardless_of_definedness",
    ): "deferred: token_admin F2/F3 namespace unconfirmed",
    (
        "tests/test_token_admin_contract.py",
        "test_f3_burn_child_preserves_midrun_undefined_tokeninfo",
    ): "deferred: token_admin F2/F3 namespace unconfirmed",
    (
        "tests/test_token_admin_contract.py",
        "test_f3_burn_midrun_undefined_tokeninfo_fails",
    ): "deferred: token_admin F2/F3 namespace unconfirmed",
    (
        "tests/test_token_admin_contract.py",
        "test_f3_burn_undefined_snapshot_preempts_phase2_setup_skip",
    ): "deferred: token_admin F2/F3 namespace unconfirmed",
    (
        "tests/test_token_admin_contract.py",
        "test_f3_burn_defined_snapshot_failure_tolerated",
    ): "deferred: token_admin F2/F3 namespace unconfirmed",
    (
        "tests/test_token_admin_contract.py",
        "test_f3_pin_lengths_child_preserves_undefined_bounds_rv",
    ): "deferred: token_admin F2/F3 namespace unconfirmed",
    (
        "tests/test_token_admin_contract.py",
        "test_f3_pin_lengths_undefined_bounds_fails",
    ): "deferred: token_admin F2/F3 namespace unconfirmed",
    (
        "tests/test_token_admin_contract.py",
        "test_f3_pin_lengths_defined_bounds_failure_still_skips",
    ): "deferred: token_admin F2/F3 namespace unconfirmed",
    # R4 STOP: file-scoped F7 analyzers with no namespace rule.
    (
        "tests/test_key_usage_policy_attribute_runtime_classification.py",
        "test_f7_policy_attribute_access_scoped_analyzer_is_clean",
    ): "deferred: analyzer F7 namespace unconfirmed",
    (
        "tests/test_metadata_object_exception_routing.py",
        "test_f7_hw_feature_attribute_access_scoped_analyzer_is_clean",
    ): "deferred: analyzer F7 namespace unconfirmed",
    # R2 STOP: non-g R44 helpers unruled (rule covers _r44_g* only).
    (
        "tests/test_call_counters_durability.py",
        "_r44_flaky_close_open",
    ): "deferred: non-g R44 helper, rule unconfirmed",
    (
        "tests/test_call_counters_durability.py",
        "_r44_f4b_staging_v1",
    ): "deferred: non-g R44 helper, rule unconfirmed",
    (
        "tests/test_call_counters_durability.py",
        "_r44_f4b_expected",
    ): "deferred: non-g R44 helper, rule unconfirmed",
    (
        "tests/test_call_counters_durability.py",
        "_r44_c2_staging_v2",
    ): "deferred: non-g R44 helper, rule unconfirmed",
    (
        "tests/test_call_counters_durability.py",
        "_r44_c2_plant_consumable",
    ): "deferred: non-g R44 helper, rule unconfirmed",
    (
        "tests/test_call_counters_durability.py",
        "_r44_f3r7_landed_batch",
    ): "deferred: non-g R44 helper, rule unconfirmed",
    (
        "tests/test_call_counters_durability.py",
        "_r44_f7_strip_orphan_keys",
    ): "deferred: non-g R44 helper, rule unconfirmed",
    (
        "tests/test_call_counters_durability.py",
        "_r44_ar7_registry_only_content",
    ): "deferred: non-g R44 helper, rule unconfirmed",
    (
        "tests/test_call_counters_durability.py",
        "_r44_ar7_lost_for",
    ): "deferred: non-g R44 helper, rule unconfirmed",
    (
        "tests/test_call_counters_durability.py",
        "_r44_ar7_colliders",
    ): "deferred: non-g R44 helper, rule unconfirmed",
    (
        "tests/test_call_counters_durability.py",
        "_r44_ar16_collision_pair",
    ): "deferred: non-g R44 helper, rule unconfirmed",
    (
        "tests/test_call_counters_durability.py",
        "_r44_ar17_renamed_sidecar_pair",
    ): "deferred: non-g R44 helper, rule unconfirmed",
    (
        "tests/test_call_counters_durability.py",
        "_plant_r44_absent_setup",
    ): "deferred: non-g R44 helper, rule unconfirmed",
    (
        "tests/test_call_counters_durability.py",
        "_plant_r44_absent_orphan",
    ): "deferred: non-g R44 helper, rule unconfirmed",
    # R4 STOP: _set_f2_env is not a ^_f2_ helper; rule unconfirmed.
    (
        "tests/test_call_counters_child.py",
        "_set_f2_env",
    ): "deferred: _set_f2_env shape outside the _f2_ rule",
    # R2 STOP: round-43 helper kept (test-func rule only); its f2 is a
    # round-43 finding code, not the probe-identity F2 infix.
    (
        "tests/test_call_counters_durability.py",
        "_r43_f2_rewrite_live_unit",
    ): "deferred: R-round helper, rule unconfirmed",
    # R4-mandated slug keeps its batch-3b milestone reference; trimming it
    # would exceed the mechanical aN rule.
    (
        "tests/test_import_skip_xfail_batch3a.py",
        "test_importaudit_a9_ec_private_import_broad_reject_xfails_after_batch3b",
    ): "kept: slug cites the batch-3b conversion milestone",
}


def _tracked_test_files() -> list[Path]:
    out = subprocess.run(
        ["git", "ls-files", "--", "*.py"],
        cwd=ROOT,
        capture_output=True,
        text=True,
        encoding="utf-8",
        check=True,
    ).stdout.split()
    return [
        ROOT / p
        for p in out
        if p.startswith("tests/") or p.startswith("src/pkcs11_check/testcases/")
    ]


def _def_names(tree: ast.AST) -> list[str]:
    names: list[str] = []
    for node in ast.walk(tree):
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


def test_no_dead_naming_codes() -> None:
    violations: list[str] = []
    for path in _tracked_test_files():
        rel = path.relative_to(ROOT).as_posix()
        base = path.name
        if base not in FILENAME_ALLOWLIST:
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
