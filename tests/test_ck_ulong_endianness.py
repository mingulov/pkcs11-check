"""CK_ULONG attribute values are NATIVE-endian; only the spec may say otherwise.

A module writes a CK_ULONG attribute as a C `unsigned long` into a caller buffer, so its
byte order is the platform's. Decoding it with a hardcoded "little" is correct on x86 and
silently wrong on a big-endian host - a latent bug that no amount of LE testing can reveal,
and a blocker for any s390x lane.

`raw/recipes.py` already does this correctly with `byteorder=sys.byteorder`; the testcase
tree drifted from that.

The exemption matters as much as the rule. IEEE 1619 defines the XTS tweak/sequence number
as LITTLE-ENDIAN by specification, so testcases/acvp/aes/test_xts.py is correct as written
and must NOT be "fixed" - it encodes with to_bytes(16, "little") on the way out for the same
reason. A blanket sweep over every hardcoded endianness would have broken it.
"""

from __future__ import annotations

import ast
import re
from collections import Counter
from pathlib import Path

PACKAGE = Path(__file__).resolve().parents[1] / "src" / "pkcs11_check"
TESTCASES = PACKAGE / "testcases"

# Outside of the test cases: every line with a fixed "little", counted for each file.
FIXED_ORDER_OUTSIDE_TESTCASES = {
    # A string of bytes becomes a number and the same string again, so that one operation
    # works on all of it. The order only has to be the same both times.
    "core/vector_checks.py": 2,
    "raw/forbidden_pages.py": 4 + 3,  # and the order of the kernel, which it looks up
    "raw/mechanism_evidence.py": 2,
    "raw/red_zones.py": 2 + 1,  # and a question for the order of the machine
    # RFC 8439 and the first ChaCha20: the block counter is little-endian.
    "raw/pack_mechanisms.py": 2,
    # A docstring that warns of it.
    "raw/pack.py": 1,
}

# Spec-mandated little-endian, not platform-dependent. Keep this list minimal and justified.
SPEC_MANDATED_LITTLE_ENDIAN = {
    "acvp/aes/test_xts.py",  # IEEE 1619 XTS tweak is little-endian by definition
    # Algorithms in software. No number of a module goes in.
    "_frodokem.py",  # FrodoKEM: the encoding of matrices, and the entries of the secret
    "_keccak.py",  # FIPS 202, B.1: the lanes of the state
}

# Line-level mandates: (file, enclosing function qualname, code before the
# marker). A `# spec-mandated-le:` comment cites the specification at the
# site; the pin list below must match every marked line exactly -- same
# function AND same multiplicity -- so a copied statement elsewhere, a new
# marker, or a stale pin all fail loudly. Prefer this over a file-level
# exemption for shared files.
SPEC_MANDATED_LITTLE_ENDIAN_LINES = [
    (
        "_ed25519ctx.py",
        "_number",
        'return int.from_bytes(encoded, "little")',
    ),
    (
        "mechanism_helpers.py",
        "build_params_from_vector",
        'counter_value = int.from_bytes(counter_bytes, "little")',
    ),
    (
        "security/test_parameter_validation.py",
        "_xts_encrypt.number",
        'return int.from_bytes(block, "little")',
    ),
    (
        "wycheproof/test_wycheproof_chacha_counter.py",
        "test_chacha20_counter",
        'counter = int.from_bytes(start, "little")',
    ),
]

_MARKER = "# spec-mandated-le:"


def _enclosing_functions(source: str) -> dict[int, str]:
    """Map each line number to its innermost enclosing function qualname.

    AST-based; lines outside any function map to "<module>". Classes join
    the qualname (Class.method); lambdas inherit their enclosing function.
    """
    tree = ast.parse(source)
    spans: list[tuple[int, int, str]] = []

    def _walk(node: ast.AST, stack: list[str]) -> None:
        for child in ast.iter_child_nodes(node):
            if isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                qual = ".".join([*stack, child.name])
                spans.append((child.lineno, child.end_lineno or child.lineno, qual))
                _walk(child, [*stack, child.name])
            else:
                _walk(child, stack)

    _walk(tree, [])
    lines: dict[int, str] = {}
    for lineno in range(1, len(source.splitlines()) + 1):
        innermost = "<module>"
        for start, end, qual in spans:
            if start <= lineno <= end and (innermost == "<module>" or len(qual) > len(innermost)):
                innermost = qual
        lines[lineno] = innermost
    return lines


def test_no_hardcoded_little_endian_ck_ulong_decodes() -> None:
    offenders: list[str] = []
    marked: list[tuple[str, str, str]] = []
    for path in TESTCASES.rglob("*.py"):
        rel = path.relative_to(TESTCASES).as_posix()
        if rel in SPEC_MANDATED_LITTLE_ENDIAN:
            continue
        text = path.read_text(encoding="utf-8")
        scopes = _enclosing_functions(text) if _MARKER in text else {}
        for lineno, line in enumerate(text.splitlines(), 1):
            if _MARKER in line:
                marked.append((rel, scopes[lineno], line.split(_MARKER, 1)[0].strip()))
                continue
            if re.search(r'from_bytes\([^)]*["\']little["\']', line):
                offenders.append(f"{rel}:{lineno}: {line.strip()}")
    assert offenders == [], (
        "CK_ULONG attribute values are native-endian; use byteorder=sys.byteorder as "
        "raw/recipes.py does. If a value is little-endian BY SPECIFICATION, cite it "
        "at the site with `# spec-mandated-le:` and pin the line in "
        "SPEC_MANDATED_LITTLE_ENDIAN_LINES.\n  " + "\n  ".join(offenders)
    )
    assert Counter(marked) == Counter(SPEC_MANDATED_LITTLE_ENDIAN_LINES), (
        "spec-mandated line markers drifted from the pin set "
        f"(marked={sorted(marked)}, pinned={sorted(SPEC_MANDATED_LITTLE_ENDIAN_LINES)})"
    )


def test_no_fixed_byte_order_outside_the_test_cases() -> None:
    """A number of the module has the byte order of the machine here too."""
    found: Counter[str] = Counter()
    for path in PACKAGE.rglob("*.py"):
        if path.is_relative_to(TESTCASES):
            continue
        for line in path.read_text(encoding="utf-8").splitlines():
            if re.search(r"""["']little["']""", line):
                found[path.relative_to(PACKAGE).as_posix()] += 1
    assert dict(found) == FIXED_ORDER_OUTSIDE_TESTCASES
