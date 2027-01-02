"""What the suite says of a module by the keys that it takes for an operation.

The module here answers by the kind of the key alone, so each test says what it takes.
"""

from __future__ import annotations

from collections.abc import Callable, Iterator
from types import SimpleNamespace
from typing import Any

import pytest

from pkcs11_check import classification
from pkcs11_check.raw.rv import CkrAssertionError
from pkcs11_check.raw.types_std import (
    CKA_TOKEN,
    CKR_DEVICE_ERROR,
    CKR_GENERAL_ERROR,
    CKR_KEY_FUNCTION_NOT_PERMITTED,
    CKR_KEY_TYPE_INCONSISTENT,
    CKR_MECHANISM_INVALID,
    CKR_OPERATION_NOT_INITIALIZED,
)
from pkcs11_check.testcases import _kept_keys
from pkcs11_check.testcases import test_misused_keys as misuse
from tests.test_unnamed_refusals import outcome

type _Rule = Callable[[misuse.Use, str], int | None]


def _knows_its_keys(use: misuse.Use, kind: str) -> int | None:
    if kind == use.right:
        return None
    other_half = kind.rsplit("-", 1)[0] == use.right.rsplit("-", 1)[0]
    return int(CKR_KEY_FUNCTION_NOT_PERMITTED if other_half else CKR_KEY_TYPE_INCONSISTENT)


def _takes_all(_use: misuse.Use, _kind: str) -> None:
    return None


def _wrong_ones(code: int) -> _Rule:
    return lambda use, kind: None if kind == use.right else int(code)


@pytest.fixture(autouse=True)
def _fresh() -> Iterator[None]:
    classification.clear()
    yield
    classification.clear()


@pytest.fixture
def ends(monkeypatch: pytest.MonkeyPatch) -> Callable[[_Rule], dict[str, str]]:
    def run(rule: _Rule) -> dict[str, str]:
        asked: list[tuple[misuse.Use, str]] = []

        def send(_keys: Any, use: misuse.Use, _mechanism: int, kind: str) -> None:
            asked.append((use, kind))
            if (code := rule(use, kind)) is not None:
                raise CkrAssertionError(use.function, code, use.function)

        monkeypatch.setattr(misuse, "send", send)
        monkeypatch.setattr(misuse.Keys, "handle", lambda _self, kind, _use: kind)
        monkeypatch.setattr(misuse, "mechanism_of", lambda _rs, use: use.mechanisms[0])
        kept = misuse.Keys()
        rs = SimpleNamespace(raw=object(), sh=1, has_mechanism_flag=lambda *_args: True)
        kept.use(rs, lambda: 1)
        found = {
            name: outcome(lambda name=name: misuse.test_misused_key(kept, name))  # type: ignore[misc]
            for name in misuse.CASES
        }
        for name, (use, wrong) in misuse.CASES.items():
            if rule(use, use.right) is None:
                assert (use, wrong) in asked, name
        return found

    return run


def test_a_module_that_knows_its_keys_passes(ends: Any) -> None:
    assert set(ends(_knows_its_keys).values()) == {"pass"}


def test_a_module_that_takes_every_key_fails(ends: Any) -> None:
    assert set(ends(_takes_all).values()) == {"fail"}
    kinds = {record.kind for record in classification.get_records()}
    assert kinds <= {"crypto", "policy"}


def test_a_poor_code_is_an_expected_failure(ends: Any) -> None:
    assert set(ends(_wrong_ones(int(CKR_DEVICE_ERROR))).values()) == {"xfail"}


def test_an_operation_that_was_lost_is_no_refusal(ends: Any) -> None:
    assert set(ends(_wrong_ones(int(CKR_OPERATION_NOT_INITIALIZED))).values()) == {"fail"}


def test_a_module_that_refuses_the_right_key_shows_nothing(ends: Any) -> None:
    """Only the first case of an operation tells it, the others are skipped."""
    found = ends(lambda _use, _kind: int(CKR_MECHANISM_INVALID))
    assert set(found.values()) == {"xfail", "skip"}
    told = {name.split(":")[0] for name, end in found.items() if end != "skip"}
    assert len(told) == sum(end != "skip" for end in found.values())


def test_a_token_that_a_wrong_key_stops_is_told_once_and_of_the_right_call(ends: Any) -> None:
    """Some devices refuse every request after an internal fault, until they are reset."""
    stopped: list[str] = []

    def rule(use: misuse.Use, kind: str) -> int | None:
        if kind != use.right:
            stopped.append(f"{use.name}: {kind}")
        return int(CKR_GENERAL_ERROR) if stopped else None

    found = ends(rule)
    failed = [name for name, end in found.items() if end != "skip"]
    assert failed == [stopped[0]] == [next(iter(misuse.CASES))]
    assert found[failed[0]] == "fail"


def test_a_stopped_token_is_not_asked_for_its_mechanisms(monkeypatch: pytest.MonkeyPatch) -> None:
    def refuse(*_args: Any) -> None:
        raise CkrAssertionError("C_GetMechanismInfo", int(CKR_GENERAL_ERROR), "C_GetMechanismInfo")

    monkeypatch.setattr(misuse, "mechanism_of", refuse)
    monkeypatch.setattr(misuse, "send", refuse)
    monkeypatch.setattr(misuse.Keys, "handle", lambda *_args: 1)
    kept = misuse.Keys()
    kept.use(SimpleNamespace(raw=object(), sh=1), lambda: 1)
    use, _ = misuse.CASES["C_Encrypt CKM_AES_CBC: ec-public"]
    with pytest.raises(pytest.fail.Exception, match="after a wrong key .* the right key too"):
        kept.has_to_work_still(use, use.mechanisms[0], "a wrong key")
    for name in ("C_Encrypt CKM_AES_CBC: ec-public", "C_Sign CKM_ECDSA_SHA256: ec-public"):
        assert outcome(lambda name=name: misuse.test_misused_key(kept, name)) == "skip"  # type: ignore[misc]
    assert outcome(lambda: misuse.test_public_key_is_not_wrapped(kept, "ec-public")) == "skip"


def test_each_half_of_each_pair_is_tried_in_the_place_of_the_other() -> None:
    swapped = {
        (use.function, use.right)
        for use, wrong in misuse.CASES.values()
        if wrong != use.right and wrong.rsplit("-", 1)[0] == use.right.rsplit("-", 1)[0]
    }
    pairs = {(use.function, use.right) for use, _ in misuse.CASES.values() if "-" in use.right}
    assert swapped == {(f, right) for f, right in pairs if right.endswith(("public", "private"))}


def test_the_names_say_what_is_tried() -> None:
    assert "C_Sign CKM_ML_DSA: ec-private" in misuse.CASES
    assert "C_Decrypt CKM_RSA_PKCS: rsa-public" in misuse.CASES
    assert "C_DecapsulateKey CKM_ML_KEM: ml-kem-public" in misuse.CASES
    assert all(use.right != wrong for use, wrong in misuse.CASES.values())


def test_only_own_keys_are_given_back(monkeypatch: pytest.MonkeyPatch) -> None:
    """A mark that an operation works is no handle: object 1 may have been on the token before."""
    gone: list[int] = []
    monkeypatch.setattr(misuse, "send", lambda *_args: None)
    monkeypatch.setattr(misuse, "gen_aes_key_or_xfail", lambda *_args: 77)
    monkeypatch.setattr(_kept_keys, "destroy_quietly", lambda _raw, _sh, key: gone.append(key))
    kept = misuse.Keys()
    kept.use(SimpleNamespace(raw=object(), sh=1), lambda: 1)
    use, _ = misuse.CASES["C_Encrypt CKM_AES_CBC: ec-public"]
    monkeypatch.setattr(misuse, "mechanism_of", lambda _rs, use: use.mechanisms[0])
    kept.mechanism_for(use)
    kept.use(kept.rs, lambda: 1)  # the next test, which uses none of this
    assert kept.give_back()
    assert gone == [77]


def test_an_aes_key_may_be_used_for_what_the_operation_needs(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    asked: dict[str, dict[Any, Any]] = {}
    for use, _ in misuse.CASES.values():
        monkeypatch.setattr(
            misuse,
            "gen_aes_key_or_xfail",
            lambda _rs, _bits, attrs, name=use.name: asked.setdefault(name, attrs) and 77,
        )
        kept = misuse.Keys()
        kept.use(SimpleNamespace(raw=object(), sh=1), lambda: 1)
        assert kept.handle("aes", use) == 77
        assert set(asked[use.name]) == {CKA_TOKEN, *use.need.attributes}
    assert asked


def test_a_truth_value_is_no_handle() -> None:
    assert _kept_keys._handles((True, False, 5, b"value")) == {5}
