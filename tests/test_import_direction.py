"""Static gate (v0.3.3 M0): pin the raw -> core import edges as an allowlist.

``pkcs11_check.raw`` is the low-level ctypes layer; ``pkcs11_check.core`` is
the orchestration layer. Imports from raw back into core exist today BY
DESIGN (the api.py counters hook, bootstrap/recipes crash-code helpers) and
are pinned here exactly as they are -- this test encodes TODAY's edges, not
an invented clean rule. Any NEW raw -> core edge fails, so layering drift
during the M1/M2 splits must be a deliberate, reviewed allowlist update.
"""

from __future__ import annotations

import ast
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
RAW_DIR = REPO_ROOT / "src" / "pkcs11_check" / "raw"

# Allowlist of TODAY's raw -> core edges (measured at v0.3.3 M0 baseline;
# line numbers below are documentary -- the gate compares (file, module) only).
_ALLOWLIST = {
    # api.py: the counters hook (every raw call records) + crash-code helper.
    "api.py": {
        "pkcs11_check.core._jsonl_append",  # :13 JsonlAppender
        "pkcs11_check.core.call_counters",  # :14 current_bucket/record_call/record_return
        "pkcs11_check.core.counters_schema",  # :15 MAX_MECH_ID
        "pkcs11_check.core.crash_codes",  # :16 ctypes_access_violation_code
    },
    # bootstrap.py: crash-code helper (top level) + token-field decode
    # (function-local at :42, explicit cycle-avoidance comment: core/loader.py
    # imports this module, so a top-level import would cycle).
    "bootstrap.py": {
        "pkcs11_check.core.crash_codes",  # :9 ctypes_access_violation_code
        "pkcs11_check.core.loader",  # :42 decode_token_field (local import)
    },
    # recipes.py: crash-code helper.
    "recipes.py": {
        "pkcs11_check.core.crash_codes",  # :20 ctypes_access_violation_code
    },
}


def _resolve_relative(package: str, level: int, module: str | None) -> str:
    """Resolve a relative import to a dotted module path ("" when intra-raw)."""
    # package is e.g. "pkcs11_check.raw" for raw/api.py; level 1 stays,
    # level 2 climbs to "pkcs11_check", deeper levels climb further.
    parts = package.split(".")
    keep = len(parts) - level + 1
    base = parts[:keep] if keep > 0 else []
    if module:
        base = [*base, *module.split(".")]
    dotted = ".".join(base)
    if dotted == "pkcs11_check.raw" or dotted.startswith("pkcs11_check.raw."):
        return ""
    return dotted


def _raw_to_core_edges() -> dict[str, set[str]]:
    """Map each raw/ file to the core modules it imports (static + dynamic)."""
    edges: dict[str, set[str]] = {}
    for path in sorted(RAW_DIR.rglob("*.py")):
        found: set[str] = set()
        package = "pkcs11_check.raw"
        tree = ast.parse(path.read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    if alias.name.startswith("pkcs11_check.core"):
                        found.add(alias.name)
            elif isinstance(node, ast.ImportFrom):
                if node.level:
                    dotted = _resolve_relative(package, node.level, node.module)
                    if dotted == "pkcs11_check.core":
                        found.update(f"pkcs11_check.core.{a.name}" for a in node.names)
                    elif dotted.startswith("pkcs11_check.core"):
                        found.add(dotted)
                elif node.module == "pkcs11_check.core":
                    # `from pkcs11_check.core import x` spells the same edge
                    # as `from pkcs11_check.core.x import ...`; normalize.
                    found.update(f"pkcs11_check.core.{a.name}" for a in node.names)
                elif node.module and node.module.startswith("pkcs11_check.core"):
                    found.add(node.module)
            elif isinstance(node, ast.Call):
                dynamic = (
                    node.func.attr == "import_module"
                    if isinstance(node.func, ast.Attribute)
                    else (isinstance(node.func, ast.Name) and node.func.id == "__import__")
                )
                if dynamic and node.args:
                    arg = node.args[0]
                    if isinstance(arg, ast.Constant) and isinstance(arg.value, str):
                        if arg.value.startswith("pkcs11_check.core"):
                            found.add(arg.value)
        if found:
            edges[path.relative_to(RAW_DIR).as_posix()] = found
    return edges


def test_raw_to_core_edges_match_allowlist() -> None:
    actual = _raw_to_core_edges()
    unexpected = {
        name: sorted(mods - _ALLOWLIST.get(name, set()))
        for name, mods in actual.items()
        if mods - _ALLOWLIST.get(name, set())
    }
    missing = {
        name: sorted(mods - actual.get(name, set()))
        for name, mods in _ALLOWLIST.items()
        if mods - actual.get(name, set())
    }
    assert not unexpected, (
        "NEW raw -> core import edge(s); if deliberate, update _ALLOWLIST "
        f"in {Path(__file__).name} with review: {unexpected}"
    )
    assert not missing, (
        "Allowlisted raw -> core edge(s) no longer present; update _ALLOWLIST "
        f"in {Path(__file__).name}: {missing}"
    )
