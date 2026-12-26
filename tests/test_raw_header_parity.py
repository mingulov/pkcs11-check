"""Verify generated raw output matches the reference baseline.

The reference files were produced from a prior header source. This test
ensures that switching header sources preserves all symbols, structs, and
function metadata that the codebase depends on.
"""

from __future__ import annotations

import ast
import re
from pathlib import Path

import pytest

from pkcs11_check.raw.types_std import CK_X9_42_MQV_DERIVE_PARAMS

TESTS_DIR = Path(__file__).parent
REF_TYPES = TESTS_DIR / "data" / "types_std_reference.py"
REF_METADATA = TESTS_DIR / "data" / "metadata_std_reference.py"


CUR_TYPES = Path(__file__).parents[1] / "src/pkcs11_check/raw/types_std.py"
_KINDS = ("constants", "typedefs", "structures")


def _is_constant(value: ast.expr) -> bool:
    """A number, or a typed constant such as ``CKA(0x1, 'CKA_X')``; else a type."""
    if isinstance(value, ast.Call):
        return isinstance(value.func, ast.Name) and value.func.id.startswith("CK")
    return all(
        isinstance(node, (ast.Constant, ast.UnaryOp, ast.BinOp, ast.operator, ast.unaryop))
        for node in ast.walk(value)
    )


def _declarations(text: str) -> dict[str, set[str]]:
    """The module's own CK declarations by kind, ``if`` blocks included."""
    found: dict[str, set[str]] = {kind: set() for kind in _KINDS}
    pending: list[ast.stmt] = list(ast.parse(text).body)
    while pending:
        node = pending.pop()
        if isinstance(node, ast.If):
            pending.extend([*node.body, *node.orelse])
        elif isinstance(node, ast.ClassDef):
            bases = {ast.unparse(base).rsplit(".", 1)[-1] for base in node.bases}
            if bases & {"Structure", "Union", "_CKStructure"} and node.name.startswith("CK_"):
                found["structures"].add(node.name)
        elif isinstance(node, (ast.Assign, ast.AnnAssign)) and node.value is not None:
            targets = node.targets if isinstance(node, ast.Assign) else [node.target]
            kind = "constants" if _is_constant(node.value) else "typedefs"
            found[kind].update(
                t.id for t in targets if isinstance(t, ast.Name) and t.id.startswith("CK")
            )
    return found


def _missing(reference: str, current: str) -> dict[str, list[str]]:
    ref, cur = _declarations(reference), _declarations(current)
    return {kind: sorted(ref[kind] - cur[kind]) for kind in _KINDS}


def _read(path: Path) -> str:
    return path.read_text(encoding="utf-8")


class TestTypesParity:
    """Every constant, typedef and struct from the reference must exist in current output."""

    @pytest.mark.parametrize("path", [REF_TYPES, CUR_TYPES], ids=["reference", "current"])
    def test_the_comparison_sees_declarations(self, path: Path) -> None:
        found = _declarations(_read(path))
        assert {"CKA_CLASS", "CKM_SHA256"} <= found["constants"]
        assert {"CK_ULONG", "CK_LONG", "CK_PARAM_TYPE"} <= found["typedefs"]
        assert {"CK_VERSION", "CK_MECHANISM"} <= found["structures"]

    @pytest.mark.parametrize("kind", _KINDS)
    def test_all_reference_declarations_present(self, kind: str) -> None:
        missing = _missing(_read(REF_TYPES), _read(CUR_TYPES))[kind]
        assert not missing, f"Missing {kind}: {missing[:20]}"

    @pytest.mark.parametrize(
        ("kind", "name", "line"),
        [
            ("constants", "CKA_CLASS", r"^CKA_CLASS = .*$"),
            ("typedefs", "CK_LONG", r"^CK_LONG = .*$"),
            ("structures", "CK_VERSION", r"^class CK_VERSION\(.*?:\n    pass$"),
        ],
    )
    def test_one_removed_name_is_reported_and_extra_names_are_legal(
        self, kind: str, name: str, line: str
    ) -> None:
        current = _read(CUR_TYPES)
        removed, count = re.subn(line, "", current, flags=re.MULTILINE)
        assert count == 1
        assert _missing(current, removed)[kind] == [name]
        assert _missing(removed, current) == {k: [] for k in _KINDS}

    def test_x942_mqv_field_names_match_oasis_header(self) -> None:
        fields = [field[0] for field in CK_X9_42_MQV_DERIVE_PARAMS._fields_]

        assert "pOtherInfo" in fields
        assert "pPublicData" in fields
        assert "pPublicData2" in fields
        assert "OtherInfo" not in fields
        assert "PublicData" not in fields
        assert "PublicData2" not in fields


def _extract_function_sigs(text: str) -> set[str]:
    # Quote-agnostic: ruff-formatted output uses double quotes, reference uses single.
    return set(re.findall(r"['\"](C_\w+)['\"]:", text))


class TestMetadataParity:
    """Every function from the reference must exist in current output."""

    def test_all_reference_functions_present(self) -> None:
        ref = _extract_function_sigs(REF_METADATA.read_text(encoding="utf-8"))
        cur = _extract_function_sigs(
            (Path(__file__).parents[1] / "src/pkcs11_check/raw/metadata_std.py").read_text(
                encoding="utf-8"
            )
        )
        missing = ref - cur
        assert ref and "C_Initialize" in ref
        assert not missing, f"Missing functions: {sorted(missing)}"

    def test_function_count_not_regressed(self) -> None:
        ref = _extract_function_sigs(REF_METADATA.read_text(encoding="utf-8"))
        cur = _extract_function_sigs(
            (Path(__file__).parents[1] / "src/pkcs11_check/raw/metadata_std.py").read_text(
                encoding="utf-8"
            )
        )
        assert len(cur) >= len(ref), f"Function count regressed: {len(cur)} < {len(ref)}"


class TestTypedConstants:
    """Verify all generated constants use typed families, not plain int."""

    def test_no_plain_int_constants(self) -> None:
        text = (Path(__file__).parents[1] / "src/pkcs11_check/raw/types_std.py").read_text(
            encoding="utf-8"
        )
        # Match lines like "CKA_TOKEN = 0x00000001" (plain int, no class wrapper)
        plain_pattern = re.compile(r"^(CK[A-Z_]+)\s*=\s*0x[0-9a-fA-F]+$", re.MULTILINE)
        plain_ints = plain_pattern.findall(text)
        assert not plain_ints, (
            f"Plain int constants found (should use typed classes): {plain_ints[:10]}"
        )
