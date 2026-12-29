"""A row without a field that the test needs is an error of the data, not one test less."""

from __future__ import annotations

import json
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest

from pkcs11_check.testcases.acvp import (
    _eddsa_helpers,
    _mldsa_helpers,
    _mlkem_helpers,
    test_acvp_ecdsa,
    test_acvp_slhdsa,
)

Rows = list[tuple[str, dict[str, Any]]]
_ED = {"curve": "ED-25519"}
_KEY = {"d": "11" * 32, "q": "22" * 32}
_SIGNED = {"message": "33", "signature": "44"}
_PURE = {"signatureInterface": "external", "preHash": "pure", "parameterSet": "SLH-DSA-SHA2-128s"}

#: The loader, the fields of the group and those of the row, each needed.
_FROM_FILE: list[tuple[Any, Callable[[], Rows], str, dict[str, str], dict[str, str]]] = [
    (_eddsa_helpers, _eddsa_helpers.load_eddsa_keygen_vectors, "EDDSA-KeyGen-1.0", _ED, _KEY),
    (
        _eddsa_helpers,
        _eddsa_helpers.load_eddsa_siggen_vectors,
        "EDDSA-SigGen-1.0",
        _ED | _KEY,
        _SIGNED,
    ),
    (
        _mldsa_helpers,
        _mldsa_helpers.load_mldsa_keygen_vectors,
        "ML-DSA-keyGen-FIPS204",
        {"parameterSet": "ML-DSA-44"},
        {"pk": "11", "sk": "22", "seed": "33"},
    ),
    (
        _mldsa_helpers,
        _mldsa_helpers.load_mldsa_siggen_vectors,
        "ML-DSA-sigGen-FIPS204",
        {"parameterSet": "ML-DSA-44"},
        _SIGNED | {"sk": "22"},
    ),
    (
        _mlkem_helpers,
        _mlkem_helpers.load_mlkem_keygen_vectors,
        "ML-KEM-keyGen-FIPS203",
        {"parameterSet": "ML-KEM-512"},
        {"ek": "11", "dk": "22"},
    ),
    (
        _mlkem_helpers,
        _mlkem_helpers.load_mlkem_encap_vectors,
        "ML-KEM-encapDecap-FIPS203",
        {"parameterSet": "ML-KEM-512", "function": "encapsulation"},
        {"ek": "11", "c": "22", "k": "33"},
    ),
    (
        _mlkem_helpers,
        _mlkem_helpers.load_mlkem_decap_vectors,
        "ML-KEM-encapDecap-FIPS203",
        {"parameterSet": "ML-KEM-512", "function": "decapsulation"},
        {"dk": "11", "c": "22", "k": "33"},
    ),
]


@pytest.mark.parametrize("case", _FROM_FILE, ids=lambda case: case[1].__name__)
def test_a_row_from_the_internal_file(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, case: Any
) -> None:
    module, load, folder, group, row = case
    monkeypatch.setattr(module, "ACVP_DIR", tmp_path)
    number = iter(range(100))

    def rows(changed_group: dict[str, str], changed_row: dict[str, str]) -> int:
        # A new folder each time: the file is cached by its path.
        place = tmp_path / str(next(number))
        monkeypatch.setattr(module, "ACVP_DIR", place)
        (place / folder).mkdir(parents=True)
        test = {"tcId": 7, "context": "", **changed_row}
        data = {"testGroups": [{"tgId": 1, **changed_group, "tests": [test]}]}
        (place / folder / "internalProjection.json").write_text(json.dumps(data), encoding="utf-8")
        return len(load())

    assert rows(group, row) == 1
    for name in row:
        without = {key: value for key, value in row.items() if key != name}
        for changed in (without, row | {name: "xy"}):
            with pytest.raises(ValueError, match=f"tcId=7 has no usable {name}"):
                rows(group, changed)
    if "message" in row:
        assert rows(group, row | {"message": ""}) == 1
    for name in group.keys() & {"d", "q"}:
        with pytest.raises(ValueError, match=f"has no usable {name}"):
            rows({key: value for key, value in group.items() if key != name}, row)


_PAIRED: list[tuple[Any, Callable[[], Rows], dict[str, str], dict[str, str], dict[str, Any]]] = [
    (test_acvp_slhdsa, test_acvp_slhdsa._load_keygen_vectors, _PURE, {}, {"sk": "11", "pk": "22"}),
    (
        test_acvp_slhdsa,
        test_acvp_slhdsa._load_sigver_vectors,
        _PURE,
        _SIGNED | {"pk": "11"},
        {"testPassed": True},
    ),
    (
        test_acvp_slhdsa,
        test_acvp_slhdsa._load_siggen_vectors,
        _PURE,
        {"message": "33", "sk": "11"},
        {},
    ),
    (
        _eddsa_helpers,
        _eddsa_helpers.load_eddsa_keyver_vectors,
        _ED,
        {"q": "22" * 32},
        {"testPassed": True},
    ),
    (
        test_acvp_ecdsa,
        lambda: test_acvp_ecdsa._load_ecdsa_siggen_vectors(det=True),
        {"curve": "P-256", "hashAlg": "SHA2-256"},
        {"message": "33"},
        {},
    ),
]


@pytest.mark.parametrize(
    "case", _PAIRED, ids=["slh-keygen", "slh-sigver", "slh-siggen", "ed", "ec"]
)
def test_a_row_with_its_answer(monkeypatch: pytest.MonkeyPatch, case: Any) -> None:
    module, load, group, row, answer = case

    def rows(changed_row: dict[str, str], changed_answer: dict[str, Any]) -> int:
        vector = {
            "algorithm": "one",
            "group": group,
            "input": {"tcId": 7, **changed_row},
            "expected": {"tcId": 7, **changed_answer},
        }
        monkeypatch.setattr(module, "load_acvp_vectors", lambda _name: [vector])
        return len(load())

    assert rows(row, answer) == 1
    for name in row:
        with pytest.raises(ValueError, match=f"tcId=7 has no usable {name}"):
            rows({key: value for key, value in row.items() if key != name}, answer)
    for name in answer.keys() - {"testPassed"}:
        with pytest.raises(ValueError, match=f"tcId=7 has no usable {name}"):
            rows(row, {key: value for key, value in answer.items() if key != name})
    if "message" in row:
        assert rows(row | {"message": ""}, answer) == 1
