"""Offline loader contract: never present a wrong or partial SHA-256 reference as complete."""

from __future__ import annotations

import json
from hashlib import sha256
from pathlib import Path
from typing import Any

import pytest

from pkcs11_check.testcases.acvp import acvp_loader

ALGORITHM = "SHA2-256-1.0"


def _documents() -> tuple[dict[str, Any], dict[str, Any]]:
    prompt: dict[str, Any] = {
        "algorithm": "SHA2-256",
        "revision": "1.0",
        "vsId": 3,
        "testGroups": [],
    }
    answer: dict[str, Any] = {**prompt, "testGroups": []}
    for group, ids in ((7, [1, 2]), (9, [3])):
        source: dict[str, Any] = {"tgId": group, "testType": "AFT", "tests": []}
        target: dict[str, Any] = {"tgId": group, "tests": []}
        for n in ids:
            msg = bytes([n])
            source["tests"].append({"tcId": n, "msg": msg.hex(), "len": 8})
            target["tests"].append({"tcId": n, "md": sha256(msg).hexdigest()})
        prompt["testGroups"].append(source)
        answer["testGroups"].append(target)
    return prompt, answer


@pytest.mark.parametrize(
    "case",
    ["ordered", "case-order", "group-order", "case-tail", "group-tail", "duplicate", "file-gap"],
)
def test_acvp_reference_identity(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, case: str
) -> None:
    monkeypatch.setattr(acvp_loader, "ACVP_DIR", tmp_path)
    monkeypatch.setattr(acvp_loader, "ACVP_AVAILABLE", True)
    directory = tmp_path / ALGORITHM
    directory.mkdir()
    prompt, answer = _documents()
    groups = answer["testGroups"]
    if case == "case-order":
        groups[0]["tests"].reverse()
    elif case == "group-order":
        groups.reverse()
    elif case == "case-tail":
        groups[0]["tests"].pop()
    elif case == "group-tail":
        groups.pop()
    elif case == "duplicate":
        groups[0]["tests"][1] = groups[0]["tests"][0]
    elif case == "file-gap":
        (directory / "prompt2.json").write_text(json.dumps({**prompt, "vsId": 4}), encoding="utf-8")
    (directory / "prompt.json").write_text(json.dumps(prompt), encoding="utf-8")
    (directory / "expectedResults.json").write_text(json.dumps(answer), encoding="utf-8")

    try:
        rows = acvp_loader.load_acvp_vectors(ALGORITHM)
    except ValueError as exc:
        # Either match by identity or reject a changed pair explicitly at the loader boundary.
        assert case != "ordered"
        assert any(token in str(exc).casefold() for token in ("acvp", "tcid", "tgid", "prompt"))
        return
    if case not in {"ordered", "case-order", "group-order"}:
        pytest.fail("partial or ambiguous fixture was silently accepted")

    refs = [(r["group"]["tgId"], r["input"]["tcId"], r["expected"]["tcId"]) for r in rows]
    assert refs == [(7, 1, 1), (7, 2, 2), (9, 3, 3)], "wrong ACVP reference pairing"
    for row in rows:
        msg = bytes.fromhex(row["input"]["msg"])
        assert sha256(msg).hexdigest() == row["expected"]["md"]


def test_absent_optional_corpus_remains_unavailable(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.setattr(acvp_loader, "ACVP_DIR", tmp_path)
    assert acvp_loader.load_acvp_vectors(ALGORITHM) == []
