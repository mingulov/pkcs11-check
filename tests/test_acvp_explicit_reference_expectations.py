"""Typed expectations for selected ML-DSA and EdDSA corpus records."""

from __future__ import annotations

import json
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest

from pkcs11_check.testcases import data
from pkcs11_check.testcases.acvp import _eddsa_helpers, _mldsa_helpers, acvp_loader

_ML = "ML-DSA-sigVer-FIPS204"
_ED_KEY = "EDDSA-KeyVer-1.0"
_ED_SIG = "EDDSA-SigVer-1.0"
_LOADERS: dict[str, Callable[[], list[tuple[str, dict[str, Any]]]]] = {
    _ML: _mldsa_helpers.load_mldsa_sigver_vectors,
    _ED_KEY: _eddsa_helpers.load_eddsa_keyver_vectors,
    _ED_SIG: _eddsa_helpers.load_eddsa_sigver_vectors,
}


def _write_pair(
    root: Path,
    monkeypatch: pytest.MonkeyPatch,
    family: str,
    verdict: dict[str, Any],
    *,
    excluded: bool = False,
) -> None:
    folder = root / family
    folder.mkdir()
    monkeypatch.setattr(acvp_loader, "ACVP_DIR", root)
    monkeypatch.setattr(data, "_vector_cache_dir", lambda: None)
    if family == _ML:
        meta = {
            "parameterSet": "unsupported" if excluded else "ML-DSA-44",
            "signatureInterface": "external",
            "preHash": "pure",
        }
        test = {"tcId": 71, "pk": "11", "message": "22", "signature": "33"}
    else:
        meta = {"curve": "unsupported" if excluded else "ED-25519", "preHash": False}
        test = {"tcId": 71, "q": "11" * 32}
        if family == _ED_SIG:
            test.update(message="22", signature="33")
    prompt = {"testGroups": [{"tgId": 1, **meta, "tests": [test]}]}
    expected = {"testGroups": [{"tgId": 1, "tests": [{"tcId": 71, **verdict}]}]}
    (folder / "prompt.json").write_text(json.dumps(prompt), encoding="utf-8")
    (folder / "expectedResults.json").write_text(json.dumps(expected), encoding="utf-8")


@pytest.mark.parametrize("family", _LOADERS)
@pytest.mark.parametrize("verdict", [True, False])
def test_explicit_reference_retains_real_boolean(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, family: str, verdict: bool
) -> None:
    _write_pair(tmp_path, monkeypatch, family, {"testPassed": verdict})
    (result,) = _LOADERS[family]()
    name, case = result
    assert name.endswith("-tc71") and case["tc_id"] == 71
    assert case["expected_pass"] is verdict


@pytest.mark.parametrize("family", _LOADERS)
@pytest.mark.parametrize(
    "verdict",
    [{}, {"testPassed": None}, {"testPassed": 0}, {"testPassed": 1}, {"testPassed": "false"}],
    ids=["absent", "null", "zero", "one", "text-false"],
)
def test_explicit_reference_does_not_invent_an_accepted_verdict(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, family: str, verdict: dict[str, Any]
) -> None:
    _write_pair(tmp_path, monkeypatch, family, verdict)
    with pytest.raises(ValueError, match=family + r".*tcId=71.*testPassed"):
        _LOADERS[family]()


@pytest.mark.parametrize("family", _LOADERS)
def test_validation_does_not_admit_an_out_of_scope_record(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, family: str
) -> None:
    _write_pair(tmp_path, monkeypatch, family, {}, excluded=True)
    assert _LOADERS[family]() == []
