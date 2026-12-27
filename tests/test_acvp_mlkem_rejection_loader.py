"""The ACVP rows with a ciphertext that ML-KEM can decrypt but must not take."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from pkcs11_check.testcases.acvp import _mlkem_helpers

_KNOWN = ("valid decapsulation", "modified ciphertext")
#: The second kind has a public key that does not fit the private one.
_NEW = ("decrypt pass decapsulation fail", "m' mismatch - off by one term")


def _write(root: Path) -> None:
    def group(function: str, key_format: str, reasons: tuple[str, ...]) -> dict[str, Any]:
        rows = [
            {"tcId": number, "dk": "01", "c": "02", "k": "03", "reason": reason}
            for number, reason in enumerate(reasons, len(reasons) * 10)
        ]
        return {
            "parameterSet": "ML-KEM-768",
            "function": function,
            "keyFormat": key_format,
            "tests": rows,
        }

    folder = root / "ML-KEM-encapDecap-FIPS203-tr1"
    folder.mkdir()
    groups = [
        group("decapsulation", "expanded", (*_KNOWN, *_NEW)),
        group("decapsulation", "seed", _NEW),
        group("decapsulationKeyCheck", "expanded", _NEW),
    ]
    (folder / "internalProjection.json").write_text(
        json.dumps({"testGroups": groups}), encoding="utf-8"
    )


def test_only_the_new_kind_with_a_right_key_is_taken(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The other set has the rest already, and a key as a seed is tested with other vectors."""
    _write(tmp_path)
    monkeypatch.setattr(_mlkem_helpers, "ACVP_DIR", tmp_path)
    rows = _mlkem_helpers.load_mlkem_rejection_vectors()
    assert [(name, row["reason"]) for name, row in rows] == [
        ("ML-KEM-decap-ML-KEM-768-tr1-tc42", _NEW[0]),
    ]
    assert (rows[0][1]["dk"], rows[0][1]["c"], rows[0][1]["k"]) == (b"\1", b"\2", b"\3")


def test_no_data_means_no_rows(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(_mlkem_helpers, "ACVP_DIR", tmp_path)
    assert _mlkem_helpers.load_mlkem_rejection_vectors() == []


def test_the_names_differ_from_those_of_the_other_set() -> None:
    first = {name for name, _row in _mlkem_helpers.load_mlkem_decap_vectors()}
    second = {name for name, _row in _mlkem_helpers.load_mlkem_rejection_vectors()}
    assert not first & second
