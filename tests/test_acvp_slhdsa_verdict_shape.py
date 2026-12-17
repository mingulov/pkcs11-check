"""A paired SLH-DSA reference must say whether verification is expected."""

from __future__ import annotations

import json
from importlib.util import module_from_spec, spec_from_file_location
from pathlib import Path
from types import ModuleType
from typing import Any

import pytest

from pkcs11_check.testcases import data
from pkcs11_check.testcases.acvp import acvp_loader

FAMILY = "SLH-DSA-sigVer-FIPS205"


@pytest.fixture
def slhdsa(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> ModuleType:
    # The stock leaf skips as a whole with no optional corpus. Import a private
    # inert copy so these metadata checks never disappear from the meta suite.
    spec = spec_from_file_location(
        "_slhdsa_verdict_inert", Path(acvp_loader.__file__).with_name("test_acvp_slhdsa.py")
    )
    assert spec is not None and spec.loader is not None
    module = module_from_spec(spec)
    with monkeypatch.context() as fixture:
        fixture.setattr(acvp_loader, "ACVP_AVAILABLE", True)
        fixture.setattr(acvp_loader, "ACVP_DIR", tmp_path / "missing-initial-pairs")
        spec.loader.exec_module(module)
    return module


def _write_pair(
    root: Path, monkeypatch: pytest.MonkeyPatch, verdict: dict[str, Any], *, excluded: bool = False
) -> None:
    folder = root / FAMILY
    folder.mkdir()
    monkeypatch.setattr(acvp_loader, "ACVP_DIR", root)
    monkeypatch.setattr(data, "_vector_cache_dir", lambda: None)
    group = {
        "tgId": 1,
        "parameterSet": "SLH-DSA-SHA2-128f",
        "signatureInterface": "internal" if excluded else "external",
        "preHash": "pure",
        "tests": [{"tcId": 17, "pk": "aa", "message": "bb", "signature": "cc", "context": "dd"}],
    }
    output = {"tgId": 1, "tests": [{"tcId": 17, **verdict}]}
    (folder / "prompt.json").write_text(json.dumps({"testGroups": [group]}), encoding="utf-8")
    (folder / "expectedResults.json").write_text(
        json.dumps({"testGroups": [output]}), encoding="utf-8"
    )


@pytest.mark.parametrize("expected", [True, False])
def test_sigver_preserves_explicit_boolean(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, slhdsa: ModuleType, expected: bool
) -> None:
    _write_pair(tmp_path, monkeypatch, {"testPassed": expected})
    (case,) = slhdsa._load_sigver_vectors()
    label, item = case
    assert label == "sigVer-SLH-DSA-SHA2-128f-tc17"
    assert item["context"] == b"\xdd"
    assert item["expected_pass"] is expected


@pytest.mark.parametrize(
    "verdict",
    [{}, {"testPassed": None}, {"testPassed": 0}, {"testPassed": 1}, {"testPassed": "false"}],
    ids=["absent", "null", "numeric-zero", "numeric-one", "text-false"],
)
def test_sigver_demands_a_boolean_before_collecting_an_external_case(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, slhdsa: ModuleType, verdict: dict[str, Any]
) -> None:
    _write_pair(tmp_path, monkeypatch, verdict)
    with pytest.raises(ValueError, match=r"SLH-DSA-sigVer-FIPS205.*tcId=17.*testPassed"):
        slhdsa._load_sigver_vectors()


def test_excluded_signature_interface_is_not_projected(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, slhdsa: ModuleType
) -> None:
    _write_pair(tmp_path, monkeypatch, {}, excluded=True)
    assert slhdsa._load_sigver_vectors() == []
