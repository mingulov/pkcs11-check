"""The tests of asynchronous sessions find each fault, and do not blame a correct module.

A module may do all of its work at once, make every call pending, or anything between.
"""

from __future__ import annotations

import contextlib
import ctypes
import io
import sys
from collections.abc import Callable, Iterator
from types import SimpleNamespace
from typing import Any

import pytest

from pkcs11_check import classification, compliance
from pkcs11_check.raw import recipes
from pkcs11_check.raw.ec import encode_named_curve_parameters
from pkcs11_check.raw.rv import CkrAssertionError
from pkcs11_check.raw.types_std import (
    CK_ULONG,
    CKA_EC_PARAMS,
    CKA_MODULUS_BITS,
    CKA_VALUE_LEN,
    CKR_ATTRIBUTE_VALUE_INVALID,
    CKR_DEVICE_ERROR,
    CKR_SESSION_COUNT,
)
from pkcs11_check.testcases import (
    _async_operation,
    _signature_schemes,
    _unjudged_refusal,
)
from pkcs11_check.testcases import test_async_sessions as tests
from pkcs11_check.testcases._probes import async_handover
from pkcs11_check.testcases._probes.runner import ProbeResult
from pkcs11_check.testcases._signature_schemes import SigningKey
from tests import _async_token
from tests._async_token import KEY, KEY_VALUE, SIGNATURE_SIZE, AsyncToken
from tests._fake_token import decode_template

_SESSION, _RESULTS = tests.TestTheSession(), tests.TestResults()
_ERRORS, _HANDOVER = tests.TestErrors(), tests.TestHandover()
_CANCEL = tests.TestCancel()

_FLAGS = _SESSION.test_the_flags_agree
_ORDINARY = _SESSION.test_an_ordinary_session_beside_it_is_never_pending
_CLOSE = _SESSION.test_closing_it_ends_a_pending_operation
_DIGEST = _RESULTS.test_digest
_PARTS = _RESULTS.test_digest_in_parts
_ENCRYPT = _RESULTS.test_encryption
_DECRYPT = _RESULTS.test_decryption
_SIGN = _RESULTS.test_signature
_VERIFY = _RESULTS.test_verification
_MAKE = _RESULTS.test_generated_key
_SHORT = _ERRORS.test_a_short_buffer_is_refused_at_once
_ERROR = _ERRORS.test_an_error_reaches_the_client
_TAKE_OVER = _HANDOVER.test_a_new_session_takes_the_operation_over
_TWO = tests.TestTwoSessions().test_each_session_gets_its_own_result
_CANCELED = _CANCEL.test_a_canceled_operation_gives_no_result
_NO_FLAG = _CANCEL.test_no_flag_cancels_nothing
_FINALIZE = _HANDOVER.test_the_operation_outlives_c_finalize

_CONFIG = SimpleNamespace(module="module", slot=0, user_pin=None, interface="auto")

_EVERY: list[tuple[Callable[..., None], tuple[Any, ...]]] = [
    (_FLAGS, ()),
    (_ORDINARY, ()),
    (_CLOSE, ()),
    (_DIGEST, ()),
    (_PARTS, ()),
    (_ENCRYPT, ()),
    (_DECRYPT, ()),
    (_SIGN, ("HMAC",)),
    (_SIGN, ("ECDSA",)),
    (_VERIFY, ("HMAC",)),
    (_MAKE, ("AES",)),
    (_MAKE, ("EC",)),
    (_MAKE, ("RSA",)),
    (_SHORT, ("digest",)),
    (_SHORT, ("encryption",)),
    (_SHORT, ("signature",)),
    (_ERROR, ()),
    (_TAKE_OVER, ()),
    (_FINALIZE, (_CONFIG,)),
    (_TWO, ()),
    (_CANCELED, (False,)),
    (_CANCELED, (True,)),
    (_NO_FLAG, ()),
]


@pytest.fixture(autouse=True)
def _host(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    """Known keys, and a clock that only the pauses move."""
    now = [0.0]

    def sleep(seconds: float) -> None:
        now[0] += seconds

    def make(_rs: Any, _family: str, _scheme: Any) -> SigningKey:
        return SigningKey(
            KEY,
            KEY,
            SIGNATURE_SIZE,
            lambda scheme, data, given: given == _async_token.signature(scheme.mechanism, data),
        )

    def forget() -> None:
        classification.clear()
        compliance.clear_notes()
        recipes.consume_session_reopen_request()
        _async_operation.reset()

    monkeypatch.setattr(_async_operation, "_clock", lambda: now[0])
    monkeypatch.setattr(_async_operation, "_sleep", sleep)
    monkeypatch.setattr(_signature_schemes, "_make_key", make)
    monkeypatch.setattr(tests, "key_with_value", lambda *_args: (KEY, KEY_VALUE))
    monkeypatch.setattr(tests, "told_attribute", _async_token.told_attribute)
    monkeypatch.delenv("_P11CHECK_PIN", raising=False)
    forget()
    yield
    forget()


def _run(
    monkeypatch: pytest.MonkeyPatch, test: Callable[..., None], token: AsyncToken, *args: Any
) -> list[tuple[str, str | None, str]]:
    """The records of a test: reason, function and outcome."""

    def probe(_name: str, params: dict[str, Any], **_options: Any) -> ProbeResult:
        told = io.StringIO()
        with contextlib.redirect_stdout(told):
            async_handover._run(SimpleNamespace(raw=token, slot_id=0), params)  # type: ignore[arg-type]
        return ProbeResult(0, told.getvalue(), "")

    monkeypatch.setattr(tests, "run_probe", probe)
    kit = tests.Kit()
    kit.use(token.session(), lambda: 1)
    classification.clear()
    try:
        test(kit, *args)
    except (pytest.fail.Exception, pytest.xfail.Exception):
        assert classification.get_records()
    return [(each.reason, each.operation, each.outcome) for each in classification.get_records()]


def _slow_functions(function: str) -> bool:
    return function in ("C_Digest", "C_DigestFinal", "C_Encrypt", "C_Sign", "C_GenerateKeyPair")


def _id(value: Any) -> str:
    return value.__name__ if callable(value) else "-".join(map(str, value))


_LAYERS: dict[str, Callable[[], AsyncToken]] = {
    "every call is pending": AsyncToken,
    "every call is pending for long": lambda: AsyncToken(questions=40),
    "every call is complete with the first question": lambda: AsyncToken(questions=0),
    "slow functions are pending": lambda: AsyncToken(pending=_slow_functions),
    "the private key comes first": lambda: AsyncToken("private_first"),
    "a pending close ends the handle": lambda: AsyncToken("gone_when_closed"),
    "no operation can be handed over": lambda: AsyncToken("unsaveable"),
    "a canceled operation ends with an error": lambda: AsyncToken("cancel_tells_later"),
    "nothing can be canceled": lambda: AsyncToken("cancel_fails"),
    "joining is pending": lambda: AsyncToken("join_is_pending"),
    "a decryption wants more room": lambda: AsyncToken("decrypts_with_room"),
}


@pytest.mark.parametrize("layer", list(_LAYERS))
@pytest.mark.parametrize(("test", "args"), _EVERY, ids=_id)
def test_a_correct_module_passes(
    monkeypatch: pytest.MonkeyPatch, layer: str, test: Callable[..., None], args: tuple[Any, ...]
) -> None:
    token = _LAYERS[layer]()
    try:
        found = _run(monkeypatch, test, token, *args)
    except pytest.skip.Exception as skipped:
        assert test == _FINALIZE or (test, args) == (_CANCELED, (True,))
        assert layer == "no operation can be handed over"
        assert "C_AsyncGetID gave no identifier" in str(skipped)
        return
    assert found == []
    assert "C_AsyncComplete" in token.calls or layer == "slow functions are pending"


_NEEDS_A_PENDING_CALL = (_CLOSE, _TAKE_OVER, _FINALIZE, _CANCELED, _NO_FLAG)


@pytest.mark.parametrize(("test", "args"), _EVERY, ids=_id)
def test_a_module_that_works_at_once_is_judged_as_well(
    monkeypatch: pytest.MonkeyPatch, test: Callable[..., None], args: tuple[Any, ...]
) -> None:
    token = AsyncToken(pending=lambda _function: False)
    if test in _NEEDS_A_PENDING_CALL:
        with pytest.raises(pytest.skip.Exception, match="pending"):
            _run(monkeypatch, test, token, *args)
    else:
        assert _run(monkeypatch, test, token, *args) == []
        noted = [each for each in compliance.get_notes() if "was pending" in each.description]
        assert len(noted) == 1
        assert noted[0].test_id.endswith(test.__name__)
    assert "C_AsyncComplete" not in token.calls


@pytest.mark.parametrize(
    ("pending", "told"),
    [
        ((), "no call in the asynchronous session was pending"),
        (("C_DigestInit",), "pending: C_DigestInit; C_Digest answered at once"),
        (("C_Digest",), "pending: C_Digest; C_DigestInit answered at once"),
        (("C_DigestInit", "C_Digest"), "pending: C_DigestInit, C_Digest"),
    ],
)
def test_a_note_names_the_functions_that_were_pending(
    monkeypatch: pytest.MonkeyPatch, pending: tuple[str, ...], told: str
) -> None:
    """A pending C_DigestInit does not show that the digest itself is asynchronous."""
    token = AsyncToken(pending=lambda function: function in pending)
    assert _run(monkeypatch, _DIGEST, token) == []
    (noted,) = compliance.get_notes()
    assert noted.description == told if pending else noted.description.startswith(told)


def test_a_function_that_is_pending_at_times_is_named_as_such(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    updates = iter([True, False])
    token = AsyncToken(pending=lambda function: function == "C_DigestUpdate" and next(updates))
    assert _run(monkeypatch, _PARTS, token) == []
    (noted,) = compliance.get_notes()
    assert noted.description == (
        "pending: C_DigestUpdate (not each time); C_DigestInit, C_DigestFinal answered at once"
    )


_FAIL, _XFAIL = "fail", "xfail"
_LIFE = "self_contradiction"

_FAULTS: list[tuple[str, Callable[..., None], tuple[Any, ...], tuple[str, str, str]]] = [
    ("wrong_when_pending", _DIGEST, (), ("wrong_result", "C_Digest", _FAIL)),
    ("wrong_when_pending", _PARTS, (), ("wrong_result", "C_Digest", _FAIL)),
    ("wrong_when_pending", _ENCRYPT, (), ("wrong_result", "C_Encrypt", _FAIL)),
    ("wrong_when_pending", _DECRYPT, (), ("wrong_result", "C_Decrypt", _FAIL)),
    ("wrong_when_pending", _SIGN, ("ECDSA",), ("wrong_result", "C_Sign", _FAIL)),
    ("result_while_pending", _DIGEST, (), (_LIFE, "C_AsyncComplete", _FAIL)),
    ("other_pvalue", _DIGEST, (), (_LIFE, "C_AsyncComplete", _FAIL)),
    ("error_no_pvalue", _ERROR, (), (_LIFE, "C_AsyncComplete", _FAIL)),
    ("wrong_ulvalue", _DIGEST, (), ("wrong_result", "C_Digest", _FAIL)),
    ("wrong_ulvalue", _SIGN, ("HMAC",), ("wrong_result", "C_Sign", _FAIL)),
    ("version_one", _DIGEST, (), (_LIFE, "C_AsyncComplete", _FAIL)),
    ("empty_the_second_time", _DIGEST, (), (_LIFE, "C_AsyncComplete", _FAIL)),
    ("other_the_second_time", _DIGEST, (), (_LIFE, "C_AsyncComplete", _FAIL)),
    ("pending_the_second_time", _DIGEST, (), ("accepted_invalid", "C_AsyncComplete", _FAIL)),
    ("writes_behind", _DIGEST, (), (_LIFE, "C_Digest", _FAIL)),
    ("short_is_pending", _SHORT, ("digest",), ("accepted_invalid", "C_Digest", _FAIL)),
    ("short_is_pending", _SHORT, ("encryption",), ("accepted_invalid", "C_Encrypt", _FAIL)),
    ("short_is_cut", _SHORT, ("signature",), ("accepted_invalid", "C_Sign", _FAIL)),
    ("short_other_code", _SHORT, ("digest",), ("honest_deviation", "C_Digest", _XFAIL)),
    ("takes_a_part", _ERROR, (), ("accepted_invalid", "C_Decrypt", _FAIL)),
    ("pending_in_ordinary", _ORDINARY, (), (_LIFE, "C_DigestInit", _FAIL)),
    ("never_ends", _DIGEST, (), (_LIFE, "C_DigestInit", _FAIL)),
    ("wrong_handle", _MAKE, ("AES",), ("wrong_result", "C_GenerateKey", _FAIL)),
    ("no_handle", _MAKE, ("AES",), ("wrong_result", "C_GenerateKey", _FAIL)),
    ("wrong_handle", _MAKE, ("EC",), ("wrong_result", "C_GenerateKeyPair", _FAIL)),
    ("one_handle_twice", _MAKE, ("RSA",), ("wrong_result", "C_GenerateKeyPair", _FAIL)),
    ("accepts_all", _VERIFY, ("HMAC",), ("accepted_invalid", "C_Verify", _FAIL)),
    ("refuses_all", _VERIFY, ("HMAC",), ("wrong_result", "C_Verify", _FAIL)),
    ("null_refused", _PARTS, (), ("honest_deviation", "C_AsyncComplete", _XFAIL)),
    ("wrong_join", _TAKE_OVER, (), ("wrong_result", "C_Digest", _FAIL)),
    ("same_id", _TAKE_OVER, (), (_LIFE, "C_AsyncGetID", _FAIL)),
    ("unknown_id", _TAKE_OVER, (), ("accepted_invalid", "C_AsyncJoin", _FAIL)),
    ("id_for_nothing", _TAKE_OVER, (), ("accepted_invalid", "C_AsyncGetID", _FAIL)),
    ("writes_after_id", _TAKE_OVER, (), (_LIFE, "C_Digest", _FAIL)),
    ("id_other_code", _TAKE_OVER, (), ("nonspec_reject", "C_AsyncGetID", _XFAIL)),
    ("join_needs_init", _TAKE_OVER, (), ("honest_deviation", "C_AsyncJoin", _XFAIL)),
    ("join_needs_init", _FINALIZE, (_CONFIG,), ("honest_deviation", "C_AsyncJoin", _XFAIL)),
    ("join_refused", _TAKE_OVER, (), ("not_operational", "C_AsyncJoin", _XFAIL)),
    ("forgets_at_finalize", _FINALIZE, (_CONFIG,), ("not_operational", "C_AsyncJoin", _XFAIL)),
    ("finalize_fails", _FINALIZE, (_CONFIG,), ("not_operational", "C_Finalize", _XFAIL)),
    ("wrong_when_pending", _FINALIZE, (_CONFIG,), ("wrong_result", "C_Digest", _FAIL)),
    ("close_refused", _CLOSE, (), (_LIFE, "C_CloseSession", _FAIL)),
    ("lives_on", _CLOSE, (), ("accepted_invalid", "C_AsyncComplete", _FAIL)),
    ("writes_after_close", _CLOSE, (), (_LIFE, "C_Digest", _FAIL)),
    ("oldest_of_all", _TWO, (), ("wrong_result", "C_Digest", _FAIL)),
    ("newest_of_all", _TWO, (), ("wrong_result", "C_Digest", _FAIL)),
    ("wrong_when_pending", _TWO, (), ("wrong_result", "C_Digest", _FAIL)),
    ("other_pvalue", _TWO, (), (_LIFE, "C_AsyncComplete", _FAIL)),
    ("cancels_nothing", _CANCELED, (False,), (_LIFE, "C_SessionCancel", _FAIL)),
    ("cancels_nothing", _CANCELED, (True,), (_LIFE, "C_SessionCancel", _FAIL)),
    ("cancel_forgets_the_id", _CANCELED, (True,), (_LIFE, "C_SessionCancel", _FAIL)),
    ("cancels_everywhere", _TWO, (), (_LIFE, "C_SessionCancel", _FAIL)),
    ("done_before_cancel", _CANCELED, (False,), ("honest_deviation", "C_SessionCancel", _XFAIL)),
    ("done_before_cancel", _CANCELED, (True,), ("honest_deviation", "C_SessionCancel", _XFAIL)),
    ("cancel_leaves_it_active", _CANCELED, (False,), (_LIFE, "C_SessionCancel", _FAIL)),
    ("cancel_other_code", _CANCELED, (False,), ("nonspec_reject", "C_SessionCancel", _XFAIL)),
    ("writes_after_cancel", _CANCELED, (False,), (_LIFE, "C_Digest", _FAIL)),
    ("wrong_when_pending", _CANCELED, (False,), ("wrong_result", "C_Digest", _FAIL)),
    ("no_flags_cancel_all", _NO_FLAG, (), (_LIFE, "C_Digest", _FAIL)),
    ("cancel_other_code", _NO_FLAG, (), ("nonspec_reject", "C_SessionCancel", _XFAIL)),
    ("flag_hidden", _FLAGS, (), (_LIFE, "C_GetSessionInfo", _FAIL)),
    ("flag_everywhere", _FLAGS, (), (_LIFE, "C_GetSessionInfo", _FAIL)),
    ("session_refused", _FLAGS, (), ("not_operational", "C_OpenSession", _XFAIL)),
    ("session_refused", _DIGEST, (), ("not_operational", "C_OpenSession", _XFAIL)),
]


@pytest.mark.parametrize(
    ("fault", "test", "args", "verdict"),
    _FAULTS,
    ids=[f"{fault}-{test.__name__}-{number}" for number, (fault, test, *_) in enumerate(_FAULTS)],
)
def test_a_fault_is_found(
    monkeypatch: pytest.MonkeyPatch,
    fault: str,
    test: Callable[..., None],
    args: tuple[Any, ...],
    verdict: tuple[str, str, str],
) -> None:
    found = _run(monkeypatch, test, AsyncToken(fault), *args)
    assert set(found) == {verdict}


def test_both_results_of_two_sessions_are_judged(monkeypatch: pytest.MonkeyPatch) -> None:
    """A mix-up is told as one, for each session, and not only as wrong bytes."""
    for fault in ("oldest_of_all", "newest_of_all"):
        found = _run(monkeypatch, _TWO, AsyncToken(fault))
        assert found == [("wrong_result", "C_Digest", _FAIL)] * 2
        for record in classification.get_records():
            assert "belongs to the data of another session" in record.summary


def test_the_digests_of_two_sessions_run_together(monkeypatch: pytest.MonkeyPatch) -> None:
    """Both are started before one is asked for, and the first questions go to both in turn."""
    token = AsyncToken(pending=_slow_functions, questions=1)
    asked: list[int] = []
    complete = token.C_AsyncComplete

    def spy(sh: int, name: Any, result: Any) -> int:
        works = sum("C_Digest" in each.works for each in token.sessions.values())
        assert works == 2 or asked[-1] != sh
        asked.append(sh)
        return complete(sh, name, result)

    monkeypatch.setattr(token, "C_AsyncComplete", spy)
    monkeypatch.setattr(token, "available_function_names", set)  # no round with a cancel
    assert _run(monkeypatch, _TWO, token) == []
    first, second = sorted(set(asked))
    assert asked == [second, first] * 2 + [first, second] * 2
    assert compliance.get_notes() == []


@pytest.mark.parametrize("pending", [0, 1])
def test_two_sessions_without_two_pending_calls_are_a_note(
    monkeypatch: pytest.MonkeyPatch, pending: int
) -> None:
    """One of them, or both, may work at once. Then there is no second round."""
    answers = iter([True] * pending + [False] * 2)
    token = AsyncToken(pending=lambda function: function == "C_Digest" and next(answers))
    assert _run(monkeypatch, _TWO, token) == []
    assert token.calls.count("C_DigestInit") == 2
    (told,) = compliance.get_notes()
    assert told.description.startswith("only one of" if pending else "none of")


def test_a_token_with_one_further_session_is_skipped(monkeypatch: pytest.MonkeyPatch) -> None:
    token = AsyncToken()
    open_it = token.C_OpenSession

    def refuse(*args: Any) -> int:
        return int(CKR_SESSION_COUNT) if len(token.sessions) == 2 else open_it(*args)

    monkeypatch.setattr(token, "C_OpenSession", refuse)
    with pytest.raises(pytest.skip.Exception, match="no further session"):
        _run(monkeypatch, _TWO, token)
    assert "C_DigestInit" not in token.calls
    assert set(token.sessions) == {1}


def test_an_identifier_that_a_cancel_left_is_found_behind_another_fault(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The refusal of a join that wants C_DigestInit first is not about the identifier."""
    token = AsyncToken("cancel_forgets_the_id", "join_needs_init")
    found = _run(monkeypatch, _CANCELED, token, True)
    assert found == [("self_contradiction", "C_SessionCancel", _FAIL)]
    assert _run(monkeypatch, _CANCELED, AsyncToken("join_needs_init"), True) == []


@pytest.mark.parametrize(("test", "args"), [(_CANCELED, (False,)), (_CANCELED, (True,))])
def test_a_cancel_that_fails_proves_nothing(
    monkeypatch: pytest.MonkeyPatch, test: Callable[..., None], args: tuple[Any, ...]
) -> None:
    assert _run(monkeypatch, test, AsyncToken("cancel_fails"), *args) == []
    told, pending = compliance.get_notes()
    assert "did not see a canceled operation" in told.description
    assert pending.description.startswith("pending: ")
    token = AsyncToken("cancel_unsupported")
    with pytest.raises(pytest.skip.Exception, match="CKR_FUNCTION_NOT_SUPPORTED"):
        _run(monkeypatch, test, token, *args)
    assert set(token.sessions) == {1}


@pytest.mark.parametrize("identified", [False, True])
@pytest.mark.parametrize(
    ("fault", "verdict"),
    [
        ("wrong_when_pending", ("wrong_result", "C_Digest", _FAIL)),
        ("writes_after_cancel", (_LIFE, "C_Digest", _FAIL)),
        ("cancel_leaves_it_active", (_LIFE, "C_SessionCancel", _FAIL)),
    ],
)
def test_work_that_ended_before_the_cancel_excuses_nothing_else(
    monkeypatch: pytest.MonkeyPatch, fault: str, verdict: tuple[str, str, str], identified: bool
) -> None:
    found = _run(monkeypatch, _CANCELED, AsyncToken("done_before_cancel", fault), identified)
    assert verdict in found


def test_a_result_that_comes_at_once_after_a_cancel_is_explained(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _run(monkeypatch, _CANCELED, AsyncToken("done_before_cancel"), False)
    (record,) = classification.get_records()
    assert "may have ended before the cancel" in record.summary
    assert "may already have freed the buffer" in record.summary


def test_a_buffer_that_is_filled_only_after_the_cancel_is_a_failure(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The result is right and comes at once, but the client may have freed the buffer."""
    found = _run(monkeypatch, _CANCELED, AsyncToken("cancels_nothing", questions=0), False)
    assert (_LIFE, "C_Digest", _FAIL) in found


@pytest.mark.parametrize(("test", "args"), [(_CANCELED, (True,)), (_TAKE_OVER, ())])
def test_a_module_without_identifiers_is_skipped(
    monkeypatch: pytest.MonkeyPatch, test: Callable[..., None], args: tuple[Any, ...]
) -> None:
    with pytest.raises(pytest.skip.Exception, match="C_AsyncGetID returns CKR_FUNCTION_NOT_SUPP"):
        _run(monkeypatch, test, AsyncToken("id_unsupported"), *args)
    assert classification.get_records() == []


class _OneAfterTheOther(AsyncToken):
    """A correct module: a digest takes ``need`` seconds, and the next starts when it is fetched."""

    def __init__(self, need: float) -> None:
        super().__init__(pending=lambda function: function == "C_Digest")
        self.need = need
        self.queue: list[int] = []
        self.end = 0.0

    def C_Digest(self, sh: int, *args: Any) -> int:  # noqa: N802
        rv = super().C_Digest(sh, *args)
        if not self.queue:
            self.end = _async_operation._clock() + self.need
        self.queue.append(sh)
        return rv

    def C_SessionCancel(self, sh: int, flags: int) -> int:  # noqa: N802
        self.queue.remove(sh)
        return super().C_SessionCancel(sh, flags)

    def C_AsyncComplete(self, sh: int, name: Any, result: Any) -> int:  # noqa: N802
        work = self.sessions[sh].works.get("C_Digest")
        if work is not None:
            now = _async_operation._clock()
            work.questions = 0 if self.queue[0] == sh and now >= self.end else 1
            if not work.questions:
                self.queue.pop(0)
                self.end = now + self.need
        return super().C_AsyncComplete(sh, name, result)


@pytest.mark.parametrize("need", [1, 35, 55])
def test_two_sessions_may_be_served_one_after_the_other(
    monkeypatch: pytest.MonkeyPatch, need: float
) -> None:
    assert _run(monkeypatch, _TWO, _OneAfterTheOther(need)) == []


@pytest.mark.parametrize(("left", "waited"), [(None, 120), (500.0, 120), (80.0, 80), (5.0, 60)])
def test_the_wait_for_two_calls_ends_with_the_time_of_the_test(
    monkeypatch: pytest.MonkeyPatch, left: float | None, waited: int
) -> None:
    """The sum of both limits, or what is left, but never less than for one call."""
    monkeypatch.setattr(_async_operation, "time_for_probes", lambda: left)
    before = _async_operation._clock()
    token = AsyncToken("never_ends", pending=lambda function: function == "C_Digest")
    assert set(_run(monkeypatch, _TWO, token)) == {(_LIFE, "C_Digest", _FAIL)}
    assert round(_async_operation._clock() - before) == waited


@pytest.mark.parametrize("skipped", [0, 1])
def test_a_skip_for_one_session_does_not_cover_the_other(
    monkeypatch: pytest.MonkeyPatch, skipped: int
) -> None:
    deliver = tests.Operation.deliver
    calls: list[object] = []

    def skip_one(*args: Any) -> Any:
        calls.append(args)
        if len(calls) - 1 == skipped:
            pytest.skip("a policy")
        return deliver(*args)

    monkeypatch.setattr(tests.Operation, "deliver", skip_one)
    found = _run(monkeypatch, _TWO, AsyncToken("wrong_when_pending"))
    assert found == [("wrong_result", "C_Digest", _FAIL)]


class _OtherSizes(AsyncToken):
    """It has no AES-256, no RSA-2048 and no P-256 keys."""

    def __init__(self, *faults: str, rv: int = int(CKR_ATTRIBUTE_VALUE_INVALID)) -> None:
        super().__init__(*faults)
        self.rv = rv
        self.asked = 0

    def _refuses(self, template: Any, count: int) -> bool:
        self.asked += 1
        attributes = dict(decode_template(template, count))
        usual = {
            CKA_VALUE_LEN: (32).to_bytes(ctypes.sizeof(CK_ULONG), sys.byteorder),
            CKA_MODULUS_BITS: (2048).to_bytes(ctypes.sizeof(CK_ULONG), sys.byteorder),
            CKA_EC_PARAMS: encode_named_curve_parameters("secp256r1"),
        }
        return any(attributes.get(int(kind)) == value for kind, value in usual.items())

    def C_GenerateKey(  # noqa: N802
        self, sh: int, mechanism: Any, template: Any, count: int, key: Any
    ) -> int:
        if self._refuses(template, count):
            return self._finish(sh, "C_GenerateKey", self.rv)
        return super().C_GenerateKey(sh, mechanism, template, count, key)

    def C_GenerateKeyPair(self, sh: int, mechanism: Any, public: Any, *rest: Any) -> int:  # noqa: N802
        if self._refuses(public, rest[0]):
            return self._finish(sh, "C_GenerateKeyPair", self.rv)
        return super().C_GenerateKeyPair(sh, mechanism, public, *rest)


@pytest.mark.parametrize("kind", ["AES", "EC", "RSA"])
def test_a_key_of_another_size_is_made_if_the_token_has_not_the_usual_one(
    monkeypatch: pytest.MonkeyPatch, kind: str
) -> None:
    function = "C_GenerateKey" if kind == "AES" else "C_GenerateKeyPair"
    token = _OtherSizes()
    assert _run(monkeypatch, _MAKE, token, kind) == []
    assert set(token.objects) == {KEY}  # nothing is left behind
    assert any("does not need that" in note.description for note in compliance.get_notes())
    # A fault in that size is found, and the size is known now: nothing is asked for twice.
    faulty = _OtherSizes("wrong_handle")
    found = _run(monkeypatch, _MAKE, faulty, kind)
    assert set(found) == {("wrong_result", function, _FAIL)}
    assert faulty.asked == 1


def test_a_refusal_that_is_not_about_the_size_is_not_asked_again(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    token = _OtherSizes(rv=int(CKR_DEVICE_ERROR))
    assert _run(monkeypatch, _MAKE, token, "AES") == [("not_operational", "C_GenerateKey", _XFAIL)]


@pytest.mark.parametrize(
    ("test", "args"),
    [(_DIGEST, ()), (_ENCRYPT, ()), (_DECRYPT, ()), (_SIGN, ("HMAC",))],
)
def test_the_same_result_a_second_time_is_a_note(
    monkeypatch: pytest.MonkeyPatch, test: Callable[..., None], args: tuple[Any, ...]
) -> None:
    """The standard does not say how long a module keeps a result."""
    assert _run(monkeypatch, test, AsyncToken("gives_it_twice"), *args) == []
    told, pending = compliance.get_notes()
    assert "gave the same result a second time" in told.description
    assert pending.description.startswith("pending: ")


def test_wrong_results_are_critical(monkeypatch: pytest.MonkeyPatch) -> None:
    _run(monkeypatch, _DIGEST, AsyncToken("wrong_when_pending"))
    (record,) = classification.get_records()
    assert (record.kind, record.severity) == ("crypto", "CRITICAL")


def test_the_wait_ends_and_later_ones_are_shorter(monkeypatch: pytest.MonkeyPatch) -> None:
    """The questions stay few, although nobody knows how long the module needs."""
    asked = []
    for test in (_DIGEST, _ENCRYPT, _DIGEST):
        # C_CloseSession is pending too, and there nobody waits any more.
        token, before = AsyncToken("never_ends"), _async_operation._clock()
        _run(monkeypatch, test, token)
        waited = _async_operation._clock() - before
        asked.append((round(waited), token.calls.count("C_AsyncComplete") < 100))
    # The session that is closed then does not complete that either.
    assert asked == [(60, True), (15, True), (1, True)]


def test_a_session_that_never_closes_costs_the_wait_once(monkeypatch: pytest.MonkeyPatch) -> None:
    before = _async_operation._clock()
    for _ in range(3):
        token = AsyncToken("never_ends", pending=lambda function: function == "C_CloseSession")
        assert _run(monkeypatch, _DIGEST, token) == []
    assert round(_async_operation._clock() - before) == 60


def test_a_refused_start_is_left_to_the_common_rule(monkeypatch: pytest.MonkeyPatch) -> None:
    with pytest.raises(CkrAssertionError) as caught:
        _run(monkeypatch, _DIGEST, AsyncToken("init_refused"))
    verdict = _unjudged_refusal.judge(caught.value, lambda _mechanism: True)
    assert verdict is not None
    assert verdict[0] == "xfail"
    assert "C_DigestInit(CKM_SHA256) refused" in verdict[1]


@pytest.mark.parametrize("faults", [(), ("session_refused",)], ids=str)
def test_a_token_without_the_flag_is_skipped(
    monkeypatch: pytest.MonkeyPatch, faults: tuple[str, ...]
) -> None:
    """C_OpenSession only "should" refuse the flag then, so a note tells if it does not."""
    token = AsyncToken("not_offered", *faults)
    with pytest.raises(pytest.skip.Exception, match="does not offer asynchronous sessions"):
        _run(monkeypatch, _FLAGS, token)
    assert len(compliance.get_notes()) == (0 if faults else 1)
    assert not classification.get_records()


def test_other_tests_ask_such_a_token_nothing(monkeypatch: pytest.MonkeyPatch) -> None:
    token = AsyncToken("not_offered")
    kit = tests.Kit()
    kit.use(token.session(), lambda: 1)
    fixture: Any = tests.kit
    with pytest.raises(pytest.skip.Exception, match="does not offer asynchronous sessions"):
        fixture.__wrapped__(kit)
    assert token.calls == []


def test_the_buffers_of_a_pending_call_are_kept(monkeypatch: pytest.MonkeyPatch) -> None:
    """The module may write into them later, also after a test that failed."""
    token = AsyncToken("never_ends", pending=_slow_functions)
    before = len(_async_operation._kept)
    _run(monkeypatch, _DIGEST, token)
    kept = _async_operation._kept[before:]
    calls = [each for each in kept if isinstance(each, tuple)]
    digest = next(output for _args, output, _keep in calls if output is not None)
    assert any(digest.buffer is each for args, _output, _keep in calls for each in args)
    assert any(type(each).__name__ == "CK_ASYNC_DATA" for each in kept)
