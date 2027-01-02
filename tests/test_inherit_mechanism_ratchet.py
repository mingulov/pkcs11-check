"""Readback-attribution zero-tolerance guard for mechanism-free ``attr_or_record`` readbacks.

``record_as()`` resolves ``mechanism`` as ``if mechanism is None and inherit_mechanism:
mechanism = _active_mechanism``. A ``C_GetAttributeValue`` readback that omits
``inherit_mechanism=False`` therefore stamps whatever mechanism the calling test last made
active onto a record that has nothing to do with it -- and because ``wrap_context_for()``
memoises per session handle, *which* mechanism gets stamped depends on test ordering and
``-k`` selection. That non-determinism was the release-blocking readback-attribution defect.

Every mechanism-free readback must pass ``inherit_mechanism=False`` at its source. This
is a zero-tolerance guard: an unguarded site would silently stamp a stale mechanism onto
an unrelated readback, and must fail this test until it is fixed.
"""

from __future__ import annotations

import ast
import collections
import pathlib

TESTCASES_ROOT = pathlib.Path(__file__).resolve().parents[1] / "src/pkcs11_check/testcases"
# R3: 462 + 3 F1 per-handle identity reads + 2 F2/F5 adopt+gate reads.
# R4p1/p3: +2 identity/seal policy reads + 1 EC_POINT metadata read (all guarded).
# 0.3.7: +1 read_required_attribute child required-attribute read (guarded).
# 0310-R5: +1 DSA import-coherence leak grade read (guarded).
# 0310-finalfix: +1 ACVP keygen leak grade read (guarded).
# ML-KEM pair and standalone answer share one strictly guarded source site.
# Profile: +2 strict sites for generated AES metadata and a fresh public EC point.
# Profile PQ: +1 strict public-value projection after the public identity proof.
# Key policy checks: +3 for copied and derived keys, +5 for repeated attributes (all guarded).
# Provider gaps: +2 KEM output attributes, +1 trusted key, +1 certificate label, +1 HSS counter.
# Secret key templates: +2; new keys of the unwrap padding test: +1 (all guarded).
# ML-KEM seed import: +1, the value of a key made from its seed (guarded).
# Medium provider gaps: +4, private objects, an imported EC point, derived keys (all guarded).
# A read-only session without a generator: +1, the class of a found object (guarded).
# X3DH secret comparison: +1, the derived values (guarded).
# AES-KW padding: +2, a generated key's value and the modulus of an unwrapped key (guarded).
# Certificate search: -3 +1, one table of attributes; optional certificate attributes: +1 (guarded).
# Host checks of generated keys: +1, a public key or shared secret (guarded).
# Values of generated keys, DSA public keys on the host: +2; restricted attributes: -1 (guarded).
# Session validation flags: +1, the flag of a validation object (guarded).
# Keys from an authenticated unwrap: +1, the attributes of the template (guarded).
# Type and length of a derived key: +2, both guarded.
# Attributes of the Baseline profile: +1 (guarded).
# Public certificates without a login: +1 (guarded).
# CKA_DESTROYABLE of an object of each origin: +1 (guarded).
# Validation indicators in Profile: +1, a field of a validation object (guarded).
# Known answers of derived keys and of a public key: +2 (guarded).
# A key of a refused request, and an attribute of a derive template: +2 (guarded).
# HKDF with an HMAC as its hash: +1, the derived value (guarded).
# Keys and mechanism objects of the 3.3 draft: +5, SM4: +1 (guarded).
# The permission of a key, read in one shared helper instead of two copies: -1 (guarded).
# Templates of a key and answers to a template, read in two shared helpers, not six copies: -4.
EXPECTED_ATTR_OR_RECORD_SITES = 522


def _unguarded_sites() -> tuple[dict[str, list[int]], int]:
    """Return unguarded sites and the total number of ``attr_or_record`` calls seen."""
    found: dict[str, list[int]] = collections.defaultdict(list)
    seen_sites = 0
    for path in sorted(TESTCASES_ROOT.rglob("*.py")):
        tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
        aliases = {"attr_or_record"}
        for node in ast.walk(tree):
            if isinstance(node, ast.ImportFrom):
                for name in node.names:
                    if name.name == "attr_or_record":
                        aliases.add(name.asname or name.name)
        for node in ast.walk(tree):
            if not isinstance(node, ast.Call):
                continue
            func = node.func
            name = func.attr if isinstance(func, ast.Attribute) else getattr(func, "id", None)
            if name not in aliases:
                continue
            seen_sites += 1
            guarded = any(
                keyword.arg == "inherit_mechanism"
                and isinstance(keyword.value, ast.Constant)
                and keyword.value.value is False
                for keyword in node.keywords
            )
            if not guarded:
                found[str(path.relative_to(TESTCASES_ROOT))].append(node.lineno)
    return dict(found), seen_sites


def test_no_mechanism_inheriting_attribute_reads() -> None:
    """Every ``attr_or_record`` site must pass ``inherit_mechanism=False``."""
    assert TESTCASES_ROOT.is_dir(), f"Testcase source root is missing: {TESTCASES_ROOT}"
    actual, seen_sites = _unguarded_sites()
    assert seen_sites > 0, (
        "Scanner saw no attr_or_record calls; readback-attribution guard would be vacuous"
    )
    assert seen_sites == EXPECTED_ATTR_OR_RECORD_SITES, (
        f"Scanner saw {seen_sites} attr_or_record calls; expected {EXPECTED_ATTR_OR_RECORD_SITES}"
    )
    violations = []
    for name, lines in sorted(actual.items()):
        violations.append(
            f"  {name}: {len(lines)} unguarded sites "
            f"(lines {', '.join(str(line) for line in lines)})"
        )
    assert not violations, (
        "attr_or_record call site(s) omit inherit_mechanism=False, so a readback can "
        "inherit the caller's active mechanism and be attributed non-deterministically:\n"
        + "\n".join(violations)
        + "\n\nPass inherit_mechanism=False at every mechanism-free readback."
    )
