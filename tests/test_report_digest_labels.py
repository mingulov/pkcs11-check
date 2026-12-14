"""The digest axis reports one label per digest, not per PRF spelling.

A group whose members inherited ``hmacsha256``, ``SHA256_HMAC`` and ``SHA-256``
describes three observations of SHA-256, so the grouped histogram must show
``hash=sha-256: 3`` instead of splitting ``1 + 2``. Explicit per-record params
keep their raw spelling at emission; the shared normalizer reunites them in
the report path.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from pkcs11_check import classification
from pkcs11_check.report.__main__ import main


def _emit(raw: str, *, inherited: bool) -> dict[str, Any]:
    """Serialize one ``not_operational`` record carrying ``raw`` as its hash."""
    classification.clear()
    try:
        labels = {"hash": raw}
        if inherited:
            classification.set_params(labels)
        classification.record_as("not_operational", params=None if inherited else dict(labels))
        return classification.serialize(classification.get_records())[0]
    finally:
        classification.clear()


@pytest.mark.parametrize(
    ("raw", "digest"),
    [
        ("hmacsha1", "sha-1"),
        ("hmacsha224", "sha-224"),
        ("hmacsha256", "sha-256"),
        ("hmacsha384", "sha-384"),
        ("hmacsha512", "sha-512"),
        ("SHA_1_HMAC", "sha-1"),
        ("SHA512_256_HMAC", "sha-512/256"),
        ("SHA3-256", "sha3-256"),
        ("other-digest", "other-digest"),
    ],
)
def test_inherited_hash_folds_to_digest(raw: str, digest: str) -> None:
    emitted = _emit(raw, inherited=True)
    assert emitted["outcome"] == "xfail"
    assert emitted["params"] == {"hash": digest}


def _grouped_report(
    tmp_path: Path, labels: list[tuple[str, str]]
) -> tuple[list[dict[str, Any]], str]:
    """Render one XFAIL group per family from explicit-spelling records."""
    log = tmp_path / "report.jsonl"
    rows = []
    for index, (family, label) in enumerate(labels):
        occurrence = _emit(label, inherited=False)
        assert occurrence["params"] == {"hash": label}
        rows.append(
            {
                "$report_type": "TestReport",
                "nodeid": f"{family}.py::test_meta[{index}]",
                "when": "call",
                "outcome": "skipped",
                "wasxfail": "synthetic",
                "user_properties": [["pkcs11_classification", [occurrence]]],
            }
        )
    log.write_text("".join(json.dumps(row) + "\n" for row in rows), encoding="utf-8")
    out = tmp_path / "out"
    assert main(["--provider", "sample", "--out", str(out), "--report-log", str(log)]) == 0
    groups = [
        json.loads(line) for line in (out / "sample.jsonl").read_text(encoding="utf-8").splitlines()
    ]
    markdown = (out / "sample.md").read_text(encoding="utf-8")
    assert sum(group["count"] for group in groups) == len(rows)
    assert all(group["outcome"] == "xfail" for group in groups)
    return groups, markdown


def test_same_group_spellings_share_one_bucket(tmp_path: Path) -> None:
    groups, _ = _grouped_report(
        tmp_path, [("same", "hmacsha256"), ("same", "SHA256_HMAC"), ("same", "SHA-256")]
    )
    assert len(groups) == 1
    assert groups[0]["param_breakdown"] == {"hash=sha-256": 3}


def test_cross_group_summary_counts_the_digest(tmp_path: Path) -> None:
    groups, text = _grouped_report(
        tmp_path,
        [("one", "hmacsha384"), ("two", "SHA384_HMAC"), ("three", "SHA-384")],
    )
    assert len(groups) == 3
    assert "hash=sha-384 (3)" in text
    assert "hash=hmacsha384" not in text


def test_nearby_digests_do_not_merge(tmp_path: Path) -> None:
    groups, text = _grouped_report(
        tmp_path,
        [
            ("one", "SHA3_256_HMAC"),
            ("two", "SHA256_HMAC"),
            ("three", "SHA512_256_HMAC"),
        ],
    )
    assert len(groups) == 3
    assert all(f"hash={name} (1)" in text for name in ("sha3-256", "sha-256", "sha-512/256"))


def test_folding_touches_only_the_hash_axis() -> None:
    assert classification.normalize_param("cipher", "hmacsha256") == "hmacsha256"
    assert classification.normalize_param("hash", "SHA512_256_HMAC") == "sha-512/256"
