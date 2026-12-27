"""Static gate: pin the raw -> core import edges as an allowlist.

``pkcs11_check.raw`` is the low-level ctypes layer; ``pkcs11_check.core`` is
the orchestration layer. Imports from raw back into core exist today BY
DESIGN (the api.py counters hook, bootstrap/recipes crash-code helpers) and
are pinned here exactly as they are -- this test encodes TODAY's edges, not
an invented clean rule. Any NEW raw -> core edge fails, so layering drift
during future file splits must be a deliberate, reviewed allowlist update.
"""

from __future__ import annotations

import ast
import sys
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]
RAW_DIR = REPO_ROOT / "src" / "pkcs11_check" / "raw"

# Allowlist of TODAY's raw -> core edges (measured when the gate was introduced;
# line numbers below are documentary -- the gate compares (file, module) only).
_ALLOWLIST = {
    # api.py: the counters hook (every raw call records) + crash-code helper.
    "api.py": {
        "pkcs11_check.core._jsonl_append",  # :13 JsonlAppender
        "pkcs11_check.core.call_counters",  # :14 current_bucket/record_call/record_return
        "pkcs11_check.core.counters_schema",  # :15 MAX_MECH_ID
        "pkcs11_check.core.crash_codes",  # :16 ctypes_access_violation_code
        "pkcs11_check.core.process_log",  # the calls of the loader
    },
    # bootstrap.py: crash-code helper (top level) + token-field decode
    # (function-local at :42, explicit cycle-avoidance comment: core/loader.py
    # imports this module, so a top-level import would cycle). target_binding is
    # imported in the function that needs it, and only for a token selected by URI:
    # every process confirms its token where it reads the slot list.
    "bootstrap.py": {
        "pkcs11_check.core.crash_codes",  # :9 ctypes_access_violation_code
        "pkcs11_check.core.loader",  # :42 decode_token_field (local import)
        "pkcs11_check.core.target_binding",  # check_bound_target (local import)
    },
    # recipes.py: crash-code helper.
    "recipes.py": {
        "pkcs11_check.core.crash_codes",  # :20 ctypes_access_violation_code
    },
    # red_zones.py: the record of the process measures the call itself.
    "red_zones.py": {
        "pkcs11_check.core.process_log",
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
        rel = path.relative_to(RAW_DIR)
        # Per-file package: RAW_DIR is always the raw package, so its stem
        # plus the file's parent parts give e.g. "pkcs11_check.raw.subpkg".
        package = ".".join(["pkcs11_check", RAW_DIR.name, *rel.parent.parts])
        tree = ast.parse(path.read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    if alias.name.startswith("pkcs11_check.core"):
                        found.add(alias.name)
            elif isinstance(node, ast.ImportFrom):
                if node.level:
                    dotted = _resolve_relative(package, node.level, node.module)
                    if dotted == "pkcs11_check" and any(a.name == "core" for a in node.names):
                        # `from .. import core` (level 2 from raw/): binds the
                        # core subpackage, the same edge as importing it by
                        # full path. Aliasing (`core as c`) still matches:
                        # ast keeps the real name in alias.name.
                        found.add("pkcs11_check.core")
                    elif dotted == "pkcs11_check.core":
                        found.update(f"pkcs11_check.core.{a.name}" for a in node.names)
                    elif dotted.startswith("pkcs11_check.core"):
                        found.add(dotted)
                elif node.module == "pkcs11_check" and any(a.name == "core" for a in node.names):
                    # `from pkcs11_check import core` (possibly aliased):
                    # binds the core subpackage; record it as a core edge.
                    found.add("pkcs11_check.core")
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


def _edges_for(
    sources: dict[str, str], tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> dict[str, set[str]]:
    """Run the gate scan over an in-memory fake RAW_DIR (same technique as the
    F1 repro: files on disk under a temp dir, RAW_DIR monkeypatched)."""
    fake = tmp_path / "raw"
    for name, src in sources.items():
        target = fake / name
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(src, encoding="utf-8")
    monkeypatch.setattr(sys.modules[__name__], "RAW_DIR", fake)
    return _raw_to_core_edges()


@pytest.mark.parametrize(
    "source",
    [
        "from pkcs11_check import core\n",
        "from pkcs11_check import core as c\n",
        "from .. import core\n",
    ],
)
def test_top_level_package_core_imports_flagged(
    source: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """F1: top-level-package spellings that bind `core` must be core edges."""
    edges = _edges_for({"bypass.py": source}, tmp_path, monkeypatch)
    assert edges == {"bypass.py": {"pkcs11_check.core"}}


def test_absolute_core_from_import_still_flagged(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Control: `from pkcs11_check.core import x` normalizes to the submodule."""
    edges = _edges_for(
        {"caught.py": "from pkcs11_check.core import loader\n"}, tmp_path, monkeypatch
    )
    assert edges == {"caught.py": {"pkcs11_check.core.loader"}}


def test_clean_file_not_flagged(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """A file with no core imports produces no edges."""
    edges = _edges_for({"clean.py": "import os\n"}, tmp_path, monkeypatch)
    assert edges == {}


def test_subpackage_relative_import_resolves(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Per-file package: level 3 from raw/sub/ reaches pkcs11_check, so
    `from ... import core` there binds core; intra-raw level-1 stays silent."""
    edges = _edges_for(
        {
            "sub/pkg.py": "from ... import core\n",
            "sub/clean.py": "from . import sibling\n",
        },
        tmp_path,
        monkeypatch,
    )
    assert edges == {"sub/pkg.py": {"pkcs11_check.core"}}
