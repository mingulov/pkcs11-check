"""Vector-source contract guards: selected bytes stay authoritative.

Two independent ACVP pairs may reuse the same group and case IDs; each
load must return its own selected bytes on every read. Cached JSON must
match a plain UTF-8 ``json.load`` of the same file, and encodings that
plain UTF-8 loading rejects (BOM, UTF-16) must stay rejected.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from pkcs11_check.testcases import data
from pkcs11_check.testcases.acvp import acvp_loader


def test_same_ids_in_independent_pairs_stay_separate(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(acvp_loader, "ACVP_DIR", tmp_path)
    for name in ("one", "two"):
        root = tmp_path / name
        root.mkdir()
        files = {
            "prompt.json": "input",
            "expectedResults.json": name,
        }
        for filename, label in files.items():
            payload = {"testGroups": [{"tgId": 2, "tests": [{"tcId": 7, "label": label}]}]}
            (root / filename).write_text(json.dumps(payload), encoding="utf-8")
    for name in ("one", "two", "two", "one"):
        (row,) = acvp_loader.load_acvp_vectors(name)
        assert row["input"]["label"] == "input"
        assert row["_vector_id"] == "tcId=7"
        assert row["expected"]["label"] == name


def test_cached_json_matches_plain_utf8_load(tmp_path: Path) -> None:
    path = tmp_path / "data.json"
    text = '{\r\n"label":"μέτρηση","note":"漢字","ids":[1,2,3]\r\n}'
    path.write_bytes(text.encode())
    with path.open(encoding="utf-8") as source:
        expected = json.load(source)
    assert data.load_json_cached(path) == expected
    assert data.load_json_cached(path) == expected


@pytest.mark.parametrize(
    ("payload", "error"),
    [
        (b'\xef\xbb\xbf{"id": 8}', json.JSONDecodeError),
        ('{"id": 8}'.encode("utf-16"), UnicodeDecodeError),
    ],
)
def test_rejected_encodings_stay_rejected(
    tmp_path: Path, payload: bytes, error: type[Exception]
) -> None:
    path = tmp_path / "data.json"
    path.write_bytes(payload)
    with path.open(encoding="utf-8") as source, pytest.raises(error):
        json.load(source)
    with pytest.raises(error):
        data.load_json_cached(path)
