"""How a page names a test that is xfailed, and which of them have one cause."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest

from pkcs11_check import classification
from pkcs11_check.core.deviations import KINDS, kind_of, outcome_word
from pkcs11_check.report.page.causes import Cause, causes
from pkcs11_check.report.page.compose import page
from pkcs11_check.report.page.run import read_run
from tests._run_folders import finding, run_folder

OK = ("passed", None)


def _deviation(text: str, reason: str = "not_operational", **more: Any) -> tuple[str, Any]:
    return "xfailed", finding("xfail", text, reason=reason, **more)


def _import(label: str, curve: str, number: int, *, named: bool = True) -> tuple[str, Any]:
    """What the vectors of Wycheproof record about a key that the module does not take."""
    code = f"{curve}: CKR_ATTRIBUTE_VALUE_INVALID" if named else "CKR_ATTRIBUTE_VALUE_INVALID"
    return _deviation(
        f"{label}: advertised but not operational ({code})",
        label=label,
        params={"curve": curve},
        vector_id=f"{curve}_test.json:tc{number}",
    )


def _found(tmp_path: Path, *tests: tuple[str, Any], outcome: str = "xfailed") -> list[Cause]:
    given = {f"test_{number}": one for number, one in enumerate(tests)}
    return causes(read_run(run_folder(tmp_path / "run", given)).cases.values(), {outcome})


def _refused(
    function: str, answer: str, mechanism: str | None, reason: str = "not_operational"
) -> tuple[str, Any]:
    call = {"function": function, "answer": answer, "mechanism": mechanism}
    return _deviation(f"{mechanism} with {function} got {answer}", reason, call=call)


def test_each_reason_of_an_xfail_has_its_words() -> None:
    given = classification._REASON_OUTCOME.items()
    wanted = {reason for reason, outcome in given if outcome == "xfail"}
    assert set(KINDS) == wanted
    assert kind_of("an old one") == KINDS["honest_deviation"]
    assert outcome_word("xfailed") == "deviation" and outcome_word("failed") == "failed"


def test_one_refused_kind_of_key_is_one_cause_for_all_curves(tmp_path: Path) -> None:
    curves = ("secp224r1", "brainpoolp224r1", "secp256k1")
    tests = [_import("ECDSA:key-import", curve, n) for n, curve in enumerate(curves)]
    tests += [_import("ECDH:EC-private-import", curve, 1, named=False) for curve in curves[:2]]
    first, second = _found(tmp_path, *tests)
    assert [len(first.tests), len(second.tests)] == [3, 2]
    assert [*first.keys] == [*curves]
    text = page(read_run(tmp_path / "run"))
    assert "3 tests · `ECDSA` · `secp224r1`, `brainpoolp224r1`, `secp256k1`" in text


@pytest.mark.parametrize("outcome", ["xfailed", "failed"])
def test_the_name_of_a_vector_makes_no_cause_of_its_own(tmp_path: Path, outcome: str) -> None:
    tests = []
    for size in ("512", "768"):
        for line in ("line87", "line173"):
            name = f"ML-KEM-{size}-{line}"
            text = f"ML-KEM-{size} modulus check [{name}]: accepted"
            _, record = _deviation(text, vector_id=name, params={"mlkem": size})
            tests.append((outcome, record | {"outcome": outcome.removesuffix("ed")}))
    (found,) = _found(tmp_path, *tests, outcome=outcome)
    assert [*found.keys] == ["ML-KEM-512", "ML-KEM-768"]


@pytest.mark.parametrize(
    ("one", "other", "number"),
    [
        pytest.param(
            _refused("C_SignInit", "CKR_ARGUMENTS_BAD", "CKM_EDDSA"),
            _refused("C_SignInit", "CKR_ARGUMENTS_BAD", "CKM_TLS_MAC"),
            2,
            id="two mechanisms do not work",
        ),
        pytest.param(
            _refused("C_SignInit", "CKR_KEY_SIZE_RANGE", "CKM_SHA256_HMAC"),
            _refused("C_SignInit", "CKR_KEY_SIZE_RANGE", "CKM_SHA512_HMAC"),
            1,
            id="one family of mechanisms",
        ),
        pytest.param(
            _refused("C_DeriveKey", "CKR_MECHANISM_PARAM_INVALID", "CKM_HKDF_DATA"),
            _refused("C_DeriveKey", "CKR_MECHANISM_PARAM_INVALID", "CKM_TLS_KDF"),
            2,
            id="key derivation is no family",
        ),
        pytest.param(
            _refused("C_VerifySignatureInit", "CKR_FUNCTION_NOT_SUPPORTED", "CKM_EDDSA"),
            _refused("C_VerifySignatureInit", "CKR_FUNCTION_NOT_SUPPORTED", "CKM_ML_DSA"),
            1,
            id="the function is not there",
        ),
        pytest.param(
            _refused("C_SignInit", "CKR_ARGUMENTS_BAD", "CKM_EDDSA", "nonspec_reject"),
            _refused("C_SignInit", "CKR_ARGUMENTS_BAD", "CKM_TLS_MAC", "nonspec_reject"),
            1,
            id="a wrong code is of the function",
        ),
    ],
)
def test_what_is_one_deviation(tmp_path: Path, one: Any, other: Any, number: int) -> None:
    assert len(_found(tmp_path, one, other)) == number


def test_a_cause_says_what_most_of_its_tests_say(tmp_path: Path) -> None:
    """One call with one wrong code can be the answer to several bad requests."""
    call = {"function": "C_UnwrapKey", "answer": "CKR_A"}
    texts = ("a huge template", "no CKA_UNWRAP", "no CKA_UNWRAP", "no data")
    tests = {
        f"test_{n}": _deviation(one, "nonspec_reject", call=call) for n, one in enumerate(texts)
    }
    text = page(read_run(run_folder(tmp_path / "run", tests)))
    assert "`C_UnwrapKey` answered `CKR_A` · 4 tests<br>no CKA\\_UNWRAP, and 2 other texts" in text


def test_the_page_groups_the_deviations_by_kind(tmp_path: Path) -> None:
    tests = {
        "test_a": _refused("C_Sign", "CKR_A", "CKM_EDDSA"),
        "test_b": _refused("C_Sign", "CKR_A", "CKM_EDDSA"),
        "test_c": _refused("C_Sign", "CKR_B", None, "nonspec_reject"),
        "test_d": _deviation("empty keys are accepted", "honest_deviation"),
        "test_e": _deviation("does more than it says", "undeclared_capability"),
        "test_f": OK,
    }
    text = page(read_run(run_folder(tmp_path / "run", tests)))
    assert "1 passed · 0 failed · 5 deviations" in text
    _, _, part = text.partition("Deviations from the standard: 4 causes for 5 tests")
    places = [part.index(f"**{words[0].upper()}{words[1:]}**: ") for words in KINDS.values()]
    assert places == sorted(places)
    assert "**Offered, but does not work**: 1 cause for 2 tests" in part
    assert "xfail" not in text
