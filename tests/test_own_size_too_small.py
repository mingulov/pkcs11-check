"""A module that refuses a buffer of the size that it named a moment before contradicts itself."""

from __future__ import annotations

from collections.abc import Callable, Iterator
from types import SimpleNamespace
from typing import Any

import pytest

from pkcs11_check import classification
from pkcs11_check.classification import record_as
from pkcs11_check.raw import recipes
from pkcs11_check.raw.rv import CkrAssertionError
from pkcs11_check.raw.types_std import (
    CKR_ARGUMENTS_BAD,
    CKR_BUFFER_TOO_SMALL,
    CKR_DEVICE_ERROR,
    CKR_OK,
)
from pkcs11_check.testcases._capability_claims import claim_refusal_passes
from pkcs11_check.testcases._operability import (
    Operability,
    OperabilityResult,
    classify_kat_clean_error,
)


@pytest.fixture(autouse=True)
def _clean() -> Iterator[None]:
    classification.clear()
    yield
    classification.clear()


def _refused(answer: int, *, named: int = 0, hint: int = 0) -> CkrAssertionError:
    """What C_Sign gives that names ``named`` bytes and answers ``answer`` to a buffer."""

    def sign(_session: int, out: Any, length: Any) -> int:
        if out is None:
            length._obj.value = named
            return int(CKR_OK)
        return int(answer)

    with pytest.raises(CkrAssertionError) as caught:
        recipes._two_call_output(
            SimpleNamespace(C_Sign=sign),  # type: ignore[arg-type]
            "C_Sign",
            1,
            output_size_hint=hint,
        )
    return caught.value


def _record(reason: str, error: CkrAssertionError) -> classification.Classification:
    try:
        raise error
    except CkrAssertionError as exc:
        return record_as(reason, label="TLS_MAC:sign", operation="C_Sign", actual=exc.rv)


@pytest.mark.parametrize("reason", ["not_operational", "honest_deviation"])
@pytest.mark.parametrize("named", [0, 32])
def test_a_refused_own_size_is_a_contradiction_whoever_records_it(reason: str, named: int) -> None:
    record = _record(reason, _refused(CKR_BUFFER_TOO_SMALL, named=named))
    assert (record.reason, record.outcome) == ("self_contradiction", "fail")
    assert f"had just asked for a buffer of {named} bytes" in str(record.summary)


@pytest.mark.parametrize("answer", [CKR_ARGUMENTS_BAD, CKR_DEVICE_ERROR])
def test_another_code_does_not_say_that_the_size_is_wrong(answer: int) -> None:
    record = _record("not_operational", _refused(answer, named=32))
    assert (record.reason, record.outcome) == ("not_operational", "xfail")


def test_a_size_that_the_caller_chose_is_no_word_of_the_module() -> None:
    record = _record("not_operational", _refused(CKR_BUFFER_TOO_SMALL, named=64, hint=32))
    assert (record.reason, record.outcome) == ("not_operational", "xfail")


def test_the_common_judge_of_an_advertised_mechanism_fails_it() -> None:
    def judge(exc: CkrAssertionError) -> None:
        rs = SimpleNamespace(raw=object(), sh=1)
        claim_refusal_passes(exc, rs, probe_key="TLS_MAC:sign")

    assert _outcome(judge) == ("fail", "self_contradiction")


def test_a_vector_of_a_working_mechanism_fails_it() -> None:
    works = OperabilityResult(Operability.OPERATIONAL, "canonical OK")

    def judge(exc: CkrAssertionError) -> None:
        classify_kat_clean_error(exc, result=works, label="AES_GCM decrypt")

    assert _outcome(judge) == ("fail", "self_contradiction")


def _outcome(judge: Callable[[CkrAssertionError], None]) -> tuple[str, str]:
    error = _refused(CKR_BUFFER_TOO_SMALL)
    with pytest.raises(pytest.fail.Exception):
        try:
            raise error
        except CkrAssertionError as exc:
            judge(exc)
    record = classification.get_records()[-1]
    return record.outcome, record.reason
