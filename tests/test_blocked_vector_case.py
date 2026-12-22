"""A vector case behind a leaked operation reports the leak and keeps its own verdict.

A module may leave an operation active that it had to end, and offer no way to
cancel it. The next case on the shared session then cannot start its own
operation. The leak becomes a finding of its own and the case runs again on a
reopened session. A module that ends its operations sees no additional call.
"""

from __future__ import annotations

from collections.abc import Callable, Iterator
from types import SimpleNamespace
from typing import Any

import pytest

from pkcs11_check import _blocked_case, classification
from pkcs11_check._blocked_case import evaluate_case, shared_vector_session
from pkcs11_check._vector_effect import VectorCase
from pkcs11_check.fixtures import RawSession
from pkcs11_check.raw import recipes
from pkcs11_check.raw.types_std import (
    CKM_DSA,
    CKR_FUNCTION_NOT_SUPPORTED,
    CKR_OK,
    CKR_OPERATION_ACTIVE,
    CKR_SIGNATURE_INVALID,
)
from pkcs11_check.testcases import _operability
from pkcs11_check.testcases._signature_policy import signature_rejected_or_xfail

FORGED = b"forged"
BAD = b"bad"


class Module:
    """Rejects BAD, accepts FORGED; ``leaks`` keeps a rejected verification active."""

    def __init__(self, *, leaks: bool = True) -> None:
        self.leaks = leaks
        self.active: set[int] = set()
        self.calls: list[str] = []

    def C_VerifyInit(self, session: int, _mech: Any, _key: int) -> int:  # noqa: N802
        self.calls.append("C_VerifyInit")
        if session in self.active:
            return int(CKR_OPERATION_ACTIVE)
        self.active.add(session)
        return int(CKR_OK)

    def C_Verify(self, session: int, _d: Any, _n: int, sig: Any, size: int) -> int:  # noqa: N802
        self.calls.append("C_Verify")
        answer = CKR_SIGNATURE_INVALID if bytes(sig[:size]) == BAD else CKR_OK
        if not (self.leaks and answer != CKR_OK):
            self.active.discard(session)
        return int(answer)

    def C_SessionCancel(self, _session: int, _flags: int) -> int:  # noqa: N802
        self.calls.append("C_SessionCancel")
        return int(CKR_FUNCTION_NOT_SUPPORTED)


@pytest.fixture(autouse=True)
def _clean() -> Iterator[None]:
    recipes.consume_session_reopen_request()
    classification.clear()
    yield
    recipes.consume_session_reopen_request()
    classification.clear()


def make_session(module: Module) -> RawSession:
    session = RawSession(module, 1, 0)  # type: ignore[arg-type]

    def reopen() -> None:
        recipes.consume_session_reopen_request()
        module.calls.append("reopen")
        session.sh += 1

    session.reopen = reopen
    return session


def invalid_case(session: RawSession, sig: bytes) -> Callable[[], None]:
    """The usual shape of an invalid-signature vector test."""

    def run() -> None:
        try:
            if recipes.verify_single(session.raw, session.sh, 1, CKM_DSA, b"m", sig):
                classification.classify("accepted_invalid", kind="crypto", label="case")
        except AssertionError as exc:
            signature_rejected_or_xfail(exc, "case")

    return run


def verdicts() -> list[tuple[str, str, str]]:
    return [(r.reason, r.outcome, r.severity) for r in classification.get_records()]


def test_forgery_directly_behind_a_leaked_operation_stays_critical(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    session = make_session(Module())
    monkeypatch.setenv("PYTEST_CURRENT_TEST", "vectors.py::test_v[tc1] (call)")
    evaluate_case(session, invalid_case(session, BAD))
    assert verdicts() == []
    monkeypatch.setenv("PYTEST_CURRENT_TEST", "vectors.py::test_v[tc2] (call)")
    with pytest.raises(pytest.fail.Exception):
        evaluate_case(session, invalid_case(session, FORGED))

    leak, own = classification.get_records()
    assert (leak.reason, leak.kind, leak.outcome) == ("self_contradiction", "lifecycle", "fail")
    assert leak.operation == "C_VerifyInit"
    for text in ("C_VerifyInit", "CKR_SIGNATURE_INVALID", "vectors.py::test_v[tc1]"):
        assert text in leak.summary
    assert "tc2" not in leak.summary
    assert (own.reason, own.severity) == ("accepted_invalid", "CRITICAL")
    assert session.sh == 2


def test_rejected_case_behind_a_leak_keeps_only_the_leak() -> None:
    session = make_session(Module())
    for _ in range(3):
        evaluate_case(session, invalid_case(session, BAD))
    # The second case found the first one's leak, the third the second one's.
    assert [reason for reason, _, _ in verdicts()] == ["self_contradiction"] * 2
    assert not any("rejected with non-clean" in r.summary for r in classification.get_records())


def test_correct_module_sees_the_same_calls_with_and_without_the_guard() -> None:
    plain, guarded = Module(leaks=False), Module(leaks=False)
    direct = make_session(plain)
    for sig in (BAD, b"good-shape", BAD):
        try:
            invalid_case(direct, sig)()
        except pytest.fail.Exception:
            pass
    expected = verdicts()
    classification.clear()
    session = make_session(guarded)
    for sig in (BAD, b"good-shape", BAD):
        try:
            evaluate_case(session, invalid_case(session, sig))
        except pytest.fail.Exception:
            pass
    assert guarded.calls == plain.calls
    assert verdicts() == expected
    assert "reopen" not in guarded.calls


def test_findings_made_before_the_block_are_kept_once() -> None:
    session = make_session(Module())
    evaluate_case(session, invalid_case(session, BAD))
    attempts = []

    def run() -> None:
        attempts.append(1)
        classification.record_as("wrong_result", kind="crypto", label="every time")
        if len(attempts) == 1:
            classification.record_as("wrong_result", kind="crypto", label="first time only")
        invalid_case(session, FORGED)()

    with pytest.raises(pytest.fail.Exception):
        evaluate_case(session, run)
    labels = [record.label for record in classification.get_records()]
    assert sorted(labels) == ["case", "every time", "first time only", "leaked operation"]


def test_second_attempt_starts_from_the_context_of_the_first() -> None:
    session = make_session(Module())
    evaluate_case(session, invalid_case(session, BAD))
    seen = []

    def run() -> None:
        seen.append(classification.record_as("honest_deviation", kind="policy").params)
        classification.set_params({"hash": "SHA-256"})
        invalid_case(session, BAD)()

    evaluate_case(session, run)
    assert seen == [None, None]


def test_case_that_blocks_itself_runs_twice_and_never_more() -> None:
    session = make_session(Module())
    runs = []

    def run() -> None:
        runs.append(1)
        invalid_case(session, BAD)()
        invalid_case(session, BAD)()

    with pytest.raises(pytest.xfail.Exception):
        evaluate_case(session, run)
    assert len(runs) == 2
    # The holder still has to reopen before the next case.
    assert recipes.session_reopen_requested()
    assert {reason for reason, _, _ in verdicts()} >= {"self_contradiction"}


def test_failed_reopen_is_not_hidden_and_keeps_the_first_verdict() -> None:
    session = make_session(Module())
    evaluate_case(session, invalid_case(session, BAD))

    def broken() -> None:
        raise OSError("no session")

    session.reopen = broken
    with pytest.raises(OSError, match="no session"):
        evaluate_case(session, invalid_case(session, FORGED))
    reasons = [reason for reason, _, _ in verdicts()]
    assert reasons.count("self_contradiction") == 1 and len(reasons) == 2


@pytest.mark.parametrize("stop", [KeyboardInterrupt(), SystemExit(1)])
def test_an_interrupt_is_never_turned_into_a_second_attempt(stop: BaseException) -> None:
    session = make_session(Module())
    evaluate_case(session, invalid_case(session, BAD))
    runs = []

    def run() -> None:
        runs.append(1)
        try:
            invalid_case(session, FORGED)()
        except BaseException:
            raise stop from None

    with pytest.raises(type(stop)):
        evaluate_case(session, run)
    assert runs == [1]


def test_a_timeout_is_never_turned_into_an_untimed_second_attempt() -> None:
    session = make_session(Module())
    evaluate_case(session, invalid_case(session, BAD))
    runs = []

    def run() -> None:
        runs.append(1)
        try:
            invalid_case(session, FORGED)()
        except BaseException:
            pytest.fail("Timeout (>60.0s) from pytest-timeout.")

    with pytest.raises(pytest.fail.Exception, match="Timeout"):
        evaluate_case(session, run)
    assert runs == [1]


def test_audited_case_starts_its_evidence_again() -> None:
    session = make_session(Module())
    evaluate_case(session, invalid_case(session, BAD))
    case = VectorCase()

    def run() -> None:
        case.prepare()
        case.begin()
        invalid_case(session, BAD)()
        case.checked()

    evaluate_case(session, run, restart=case.restart)
    assert case.stage == "checked"


def test_blocked_probe_is_not_remembered_as_not_operational() -> None:
    _operability.reset_operability_cache()
    result = _operability.OperabilityResult(_operability.Operability.NOT_OPERATIONAL, "blocked")
    good = _operability.OperabilityResult(_operability.Operability.OPERATIONAL, "")

    def blocked() -> _operability.OperabilityResult:
        recipes.request_session_reopen()
        return result

    try:
        assert _operability.probe_operability("k", blocked) is result
        recipes.consume_session_reopen_request()
        assert _operability.probe_operability("k", lambda: good) is good
        assert _operability.probe_operability("k", blocked) is good
    finally:
        _operability.reset_operability_cache()


def _item(params: dict[str, Any], session: Any) -> Any:
    return SimpleNamespace(
        callspec=SimpleNamespace(params=params), funcargs={"p11_module_session": session}
    )


def test_guard_covers_vector_cases_on_the_shared_session_only() -> None:
    session = make_session(Module())
    assert shared_vector_session(_item({"vec_id": "a", "vec": {}}, session)) is session
    assert shared_vector_session(_item({"vec_id": "a", "vector": {}}, session)) is session
    assert shared_vector_session(_item({"size": 3}, session)) is None
    assert shared_vector_session(SimpleNamespace(funcargs={"p11_module_session": session})) is None
    session.reopen = None
    assert shared_vector_session(_item({"vec": {}}, session)) is None


def test_hook_repeats_the_case_with_its_own_arguments() -> None:
    session = make_session(Module())
    evaluate_case(session, invalid_case(session, BAD))
    evidence = VectorCase()

    def test(p11_module_session: RawSession, vec: dict[str, bytes], p11_vector: VectorCase) -> None:
        p11_vector.begin()
        invalid_case(p11_module_session, vec["sig"])()

    funcargs = {
        "p11_module_session": session,
        "vec": {"sig": FORGED},
        "p11_vector": evidence,
        "unused": 1,
    }
    item: Any = SimpleNamespace(
        callspec=SimpleNamespace(params={"vec": funcargs["vec"]}),
        funcargs=funcargs,
        obj=test,
        _fixtureinfo=SimpleNamespace(argnames=("p11_module_session", "vec", "p11_vector")),
    )
    hook = _blocked_case.pytest_pyfunc_call_vectors(item)
    next(hook)
    # What pytest's own implementation does with the first attempt.
    with pytest.raises(pytest.xfail.Exception) as first:
        test(session, {"sig": FORGED}, evidence)
    with pytest.raises(pytest.fail.Exception):
        hook.throw(first.value)
    assert [reason for reason, _, _ in verdicts()] == ["self_contradiction", "accepted_invalid"]


def test_plugin_installs_the_guard() -> None:
    from pkcs11_check import plugin

    assert plugin.pytest_pyfunc_call_vectors is _blocked_case.pytest_pyfunc_call_vectors
