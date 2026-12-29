"""A module may refuse a DES key with a wrong parity (PKCS#11 v3.2, 6.18.3): no vector has one."""

from __future__ import annotations

import json
import runpy
from pathlib import Path

import pytest

_ROOT = Path(__file__).parents[1]
_DATA = _ROOT / "src/pkcs11_check/testcases/data/mechanism_vectors"
_FILES = sorted(_DATA.glob("des*.json"))
#: These are from a standard, and have no generator of the same shape.
_GENERATED = [path.stem for path in _FILES if path.stem != "des_feedback"]


def test_there_are_files() -> None:
    assert len(_FILES) == 13


@pytest.mark.parametrize("path", _FILES, ids=lambda path: path.stem)
def test_each_byte_of_each_key_has_an_odd_number_of_ones(path: Path) -> None:
    keys = [
        bytes.fromhex(row["key_hex"])
        for row in json.loads(path.read_text(encoding="utf-8"))["vectors"]
    ]
    assert keys
    for key in keys:
        assert [byte for byte in key if byte.bit_count() % 2 == 0] == []


@pytest.mark.parametrize("name", _GENERATED)
def test_the_generator_makes_the_same_file(name: str) -> None:
    script = runpy.run_path(str(_ROOT / "scripts/generate_mechanism_vectors.py"))
    assert script[f"generate_{name}"]() == json.loads(
        (_DATA / f"{name}.json").read_text(encoding="utf-8")
    )
