"""The one verdict for a clean refusal that no test judged.

Devices differ: no AES-ECB, no random generator, one use per RSA key. A correct
module may refuse what a test needs, and that must neither count as a fault nor
disappear from the report. Everything that is a fault must stay a failure.
"""

from __future__ import annotations

import ctypes
import json
from itertools import product
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from pkcs11_check import classification as C  # noqa: N812 - existing classification convention
from pkcs11_check._plugin_report_attach import _apply_recorded_outcome, _judge_unjudged_refusal
from pkcs11_check.raw import known_state, recipes
from pkcs11_check.raw import types_std as ck
from pkcs11_check.raw.api import RawPKCS11
from pkcs11_check.raw.rv import (
    REFUSAL_RVS,
    Asked,
    CkrAssertionError,
    ever_accepted,
    expect_rv,
    last_call,
    share_requests,
    worked_in,
)
from pkcs11_check.testcases import _parameter_sets, test_mech_negative, test_mech_wrap
from pkcs11_check.testcases._probes import (
    ckr_raw_state,
    error_path_kwp,
    secret_key_value_len,
    session,
)
from pkcs11_check.testcases._probes.runner import run_probe
from pkcs11_check.testcases._unjudged_refusal import (
    _MAKES_KEY,
    _STARTS_USE,
    judge,
    note_uses_in_probe,
    refused_call_from,
    refused_call_line,
)
from pkcs11_check.testcases.ckr import test_ckr_raw_state

ECB = int(ck.CKM_AES_ECB)


@pytest.fixture(autouse=True)
def _fresh() -> Any:
    for reset in (C.clear, ever_accepted.clear, known_state.forget_everything):
        reset()
    last_call.seen = None
    yield
    for reset in (C.clear, ever_accepted.clear, known_state.forget_everything):
        reset()
    last_call.seen = None


def _error(
    code: int,
    function: str | None = "C_EncryptInit",
    mechanism: int | None = ECB,
    *,
    ok: bool = True,
) -> CkrAssertionError:
    """The error that ``expect_rv`` raises after a module call returned ``code``."""
    if function is not None:
        last_call.seen = (Asked(function, mechanism), int(code))
    with pytest.raises(CkrAssertionError) as caught:
        expect_rv(int(code), *((ck.CKR_OK,) if ok else (ck.CKR_KEY_HANDLE_INVALID,)))
    return caught.value


def _session(*listed: int) -> Any:
    return SimpleNamespace(advertised_mechanism_id=lambda m: m if m in listed else None)


def _judge(exc: BaseException, session: Any = None, when: str = "call") -> Any:
    report = SimpleNamespace(when=when, outcome="failed", longrepr="trace")
    item: Any = SimpleNamespace(funcargs={"p11_raw_session": session} if session else {})
    call: Any = SimpleNamespace(excinfo=SimpleNamespace(type=type(exc), value=exc))
    _judge_unjudged_refusal(item, report, call)
    return report


@pytest.mark.parametrize("when", ["setup", "call"])
def test_a_mechanism_the_token_never_offered_is_a_skip(when: str) -> None:
    report = _judge(_error(ck.CKR_MECHANISM_INVALID), _session(), when)
    assert report.outcome == "skipped" and not hasattr(report, "wasxfail")
    assert "does not offer CKM_AES_ECB" in report.longrepr[2]
    assert not C.get_records()


@pytest.mark.parametrize("session", [_session(ECB), None], ids=["listed", "list-unknown"])
def test_a_mechanism_the_token_offers_but_refuses_is_recorded(session: Any) -> None:
    report = _judge(_error(ck.CKR_MECHANISM_INVALID), session)
    assert report.outcome == "skipped" and "CKR_MECHANISM_INVALID" in report.wasxfail
    (record,) = C.get_records()
    assert (record.outcome, record.reason) == ("xfail", "not_operational")
    assert (record.operation, record.mechanism) == ("C_EncryptInit", "CKM_AES_ECB")
    assert record.actual_ckr == "CKR_MECHANISM_INVALID"


def test_an_unlisted_mechanism_refused_with_another_code_is_recorded() -> None:
    """Only the right code says "I do not have it"; any other one is a deviation."""
    report = _judge(_error(ck.CKR_KEY_TYPE_INCONSISTENT), _session())
    assert "CKR_KEY_TYPE_INCONSISTENT" in report.wasxfail and C.get_records()


@pytest.mark.parametrize("function", sorted(_MAKES_KEY | _STARTS_USE))
@pytest.mark.parametrize("code", sorted(REFUSAL_RVS))
def test_every_clean_refusal_keeps_its_code_and_function(function: str, code: int) -> None:
    exc = _error(code, function)
    report = _judge(exc, _session(ECB))
    if code == ck.CKR_PARAMETER_SET_NOT_SUPPORTED and function in _parameter_sets._MAKES_KEY:
        # The token does not have this one set: a missing capability.
        assert report.outcome == "skipped" and not hasattr(report, "wasxfail")
        assert "parameter set" in report.longrepr[2] and not C.get_records()
        return
    assert report.outcome == "skipped" and function in report.wasxfail
    (record,) = C.get_records()
    assert record.operation == function and record.actual_ckr is not None


WRAPS = ("C_WrapKey", "C_WrapKeyAuthenticated")
UNWRAPS = ("C_UnwrapKey", "C_UnwrapKeyAuthenticated", "C_DecapsulateKey")
ABOUT_A_WRAP = (
    ck.CKR_KEY_NOT_WRAPPABLE,
    ck.CKR_WRAPPING_KEY_SIZE_RANGE,
    ck.CKR_WRAPPING_KEY_TYPE_INCONSISTENT,
)
ABOUT_AN_UNWRAP = (ck.CKR_UNWRAPPING_KEY_SIZE_RANGE, ck.CKR_UNWRAPPING_KEY_TYPE_INCONSISTENT)


@pytest.mark.parametrize(
    ("function", "code"),
    [*product(WRAPS, ABOUT_A_WRAP), *product(UNWRAPS, ABOUT_AN_UNWRAP)],
)
def test_a_refusal_with_a_code_for_this_function_is_recorded(function: str, code: int) -> None:
    """A token may wrap a key with certain other keys only, and has these codes to say so."""
    report = _judge(_error(code, function), _session(ECB))
    assert report.outcome == "skipped" and function in report.wasxfail
    assert [record.reason for record in C.get_records()] == ["not_operational"]


@pytest.mark.parametrize(
    ("function", "code"),
    [
        *product(["C_EncryptInit", "C_GenerateKey", *UNWRAPS], ABOUT_A_WRAP),
        *product(["C_DecryptInit", "C_DeriveKey", *WRAPS], ABOUT_AN_UNWRAP),
    ],
)
def test_such_a_code_from_another_function_says_nothing(function: str, code: int) -> None:
    report = _judge(_error(code, function), _session(ECB))
    assert report.outcome == "failed" and not C.get_records()


@pytest.mark.parametrize(
    "refusals",
    [
        test_mech_wrap._WRAP_RUNTIME_REJECT_RVS,
        test_mech_negative._WRAP_SETUP_REJECT_RVS,
        error_path_kwp._WRAP_SETUP_REJECT_RVS,
        secret_key_value_len._WRAP_SETUP_REJECT_RVS,
    ],
    ids=["mech_wrap", "mech_negative", "error_path_kwp", "secret_key_value_len"],
)
def test_a_list_of_refused_wraps_has_each_code_for_it(refusals: tuple[int, ...]) -> None:
    assert set(ABOUT_A_WRAP) <= set(refusals)


@pytest.mark.parametrize(
    "code",
    [
        ck.CKR_DEVICE_ERROR,
        ck.CKR_GENERAL_ERROR,
        ck.CKR_FUNCTION_FAILED,
        ck.CKR_HOST_MEMORY,
        ck.CKR_DEVICE_MEMORY,
        ck.CKR_OPERATION_ACTIVE,
        ck.CKR_KEY_HANDLE_INVALID,
        ck.CKR_KEY_FUNCTION_NOT_PERMITTED,
        ck.CKR_OBJECT_HANDLE_INVALID,
        ck.CKR_SESSION_HANDLE_INVALID,
        ck.CKR_USER_NOT_LOGGED_IN,
        ck.CKR_SIGNATURE_INVALID,
        ck.CKR_ENCRYPTED_DATA_INVALID,
        ck.CKR_CRYPTOKI_NOT_INITIALIZED,
        ck.CKR_RANDOM_NO_RNG,
        0x12345678,
    ],
    ids=str,
)
@pytest.mark.parametrize("function", ["C_EncryptInit", "C_GenerateKeyPair"])
def test_a_fault_stays_a_failure(code: int, function: str) -> None:
    if code == ck.CKR_KEY_FUNCTION_NOT_PERMITTED:
        ever_accepted.add((function, ECB))  # see the tests about the refused use of a key
    report = _judge(_error(code, function), _session())
    assert report.outcome == "failed" and not C.get_records()


@pytest.mark.parametrize(
    "function",
    ["C_OpenSession", "C_Login", "C_FindObjectsInit", "C_GetAttributeValue", "C_DestroyObject"]
    + ["C_SetAttributeValue", "C_GetTokenInfo", "C_Encrypt", "C_Verify", "C_SignFinal", None],
)
def test_what_every_module_must_serve_stays_a_failure(function: str | None) -> None:
    """C_Encrypt after an accepted C_EncryptInit is a promise that was not kept."""
    report = _judge(_error(ck.CKR_ARGUMENTS_BAD, function, None), _session())
    assert report.outcome == "failed" and not C.get_records()


def test_a_check_that_expects_a_refusal_is_never_excused() -> None:
    """A wrong code on invalid input is the finding of that test."""
    report = _judge(_error(ck.CKR_MECHANISM_INVALID, ok=False), _session())
    assert report.outcome == "failed" and not C.get_records()


@pytest.mark.parametrize("exc", [AssertionError("wrong ciphertext"), ValueError("bug of a test")])
def test_other_exceptions_stay_failures(exc: BaseException) -> None:
    assert _judge(exc, _session()).outcome == "failed"


@pytest.mark.parametrize(
    ("function", "before", "excused"),
    [("C_Sign", False, True), ("C_SignUpdate", False, True), ("C_Sign", True, False)]
    + [("C_Encrypt", False, False), ("C_SignInit", False, False)],
)
def test_a_message_that_is_too_long_to_sign_is_recorded(
    function: str, before: bool, excused: bool
) -> None:
    """Unless the module signed as much before, or the code is about something else."""
    exc = _error(ck.CKR_DATA_LEN_RANGE, function)
    exc.accepted_before = before
    assert hasattr(_judge(exc, _session(ECB)), "wasxfail") is excused


def test_an_optional_function_the_module_lacks_is_a_skip() -> None:
    report = _judge(_error(ck.CKR_FUNCTION_NOT_SUPPORTED, "C_CopyObject", None))
    assert "C_CopyObject is not supported" in report.longrepr[2]


def test_a_module_without_import_is_a_skip() -> None:
    missing = _error(ck.CKR_FUNCTION_NOT_SUPPORTED, "C_CreateObject", None)
    for report in (_judge(missing), _judge(_probe_ends(missing, None))):
        assert "C_CreateObject is not supported by the module" in report.longrepr[2]
    assert not C.get_records()


@pytest.mark.parametrize("name", ["C_DestroyObject", "C_FindObjectsInit", "C_SetAttributeValue"])
def test_a_missing_function_for_objects_is_a_skip_unless_it_worked(name: str) -> None:
    missing = _error(ck.CKR_FUNCTION_NOT_SUPPORTED, name, None)
    for report in (_judge(missing), _judge(_probe_ends(missing, None))):
        assert f"{name} is not supported by the module" in report.longrepr[2]
    gone = _error(ck.CKR_FUNCTION_NOT_SUPPORTED, name, None)
    gone.accepted_before = True
    assert _judge(gone).outcome == "failed"


_IN_PARTS = [
    "C_EncryptUpdate",
    "C_DecryptUpdate",
    "C_DigestUpdate",
    "C_DigestKey",
    "C_DigestFinal",
    "C_SignUpdate",
    "C_VerifyUpdate",
    "C_VerifySignatureUpdate",
    "C_DigestEncryptUpdate",
    "C_SignMessageNext",
]


@pytest.mark.parametrize("name", _IN_PARTS)
def test_an_operation_in_parts_that_the_module_lacks_is_a_skip(name: str) -> None:
    """The operation started, and there is no function to go on with it. That is no fault."""
    missing = _error(ck.CKR_FUNCTION_NOT_SUPPORTED, name, None)
    report = _judge(missing)
    assert report.outcome == "skipped" and not hasattr(report, "wasxfail")
    assert f"{name} is not supported by the module" in report.longrepr[2]
    assert not C.get_records()


@pytest.mark.parametrize("worked", ["C_DigestUpdate", "C_DigestFinal"])
def test_an_operation_in_parts_that_worked_is_not_missing(
    monkeypatch: pytest.MonkeyPatch, worked: str
) -> None:
    """Nor is the end of one whose data the module took: it could never be ended."""
    monkeypatch.setitem(worked_in, worked, "a test")
    gone = _error(ck.CKR_FUNCTION_NOT_SUPPORTED, "C_DigestFinal", None)
    assert _judge(gone).outcome == "failed"


@pytest.mark.parametrize("code", [ck.CKR_FUNCTION_FAILED, ck.CKR_OPERATION_NOT_INITIALIZED])
def test_another_code_in_the_middle_of_an_operation_stays_a_failure(code: int) -> None:
    assert _judge(_error(code, "C_DigestUpdate", None)).outcome == "failed"


def test_a_refusal_never_hides_a_finding_of_the_same_test() -> None:
    """The test recorded a finding and then asked for something that the module lacks."""
    C.record_as("wrong_result", label="readback")
    missing = _error(ck.CKR_FUNCTION_NOT_SUPPORTED, "C_FindObjectsInit", None)
    report = _judge(missing)
    _apply_recorded_outcome(report, C.get_records())
    assert report.outcome == "failed" and "readback" in report.longrepr


def test_an_import_that_worked_before_is_not_missing() -> None:
    gone = _error(ck.CKR_FUNCTION_NOT_SUPPORTED, "C_CreateObject", None)
    gone.accepted_before = True
    assert _judge(gone).outcome == "failed"


def test_a_listed_mechanism_without_its_function_is_recorded() -> None:
    report = _judge(_error(ck.CKR_FUNCTION_NOT_SUPPORTED, "C_WrapKey"), _session(ECB))
    assert hasattr(report, "wasxfail") and C.get_records()


def test_a_mechanism_list_that_fails_does_not_excuse_the_module() -> None:
    def broken(_mechanism: int) -> int:
        raise CkrAssertionError("C_GetMechanismList", int(ck.CKR_DEVICE_ERROR))

    session = SimpleNamespace(advertised_mechanism_id=broken)
    assert hasattr(_judge(_error(ck.CKR_MECHANISM_INVALID), session), "wasxfail")


def test_the_call_layer_names_function_and_mechanism() -> None:
    """End to end: a real call through the dispatcher, then an unnamed ``expect_rv``."""
    table = ctypes.create_string_buffer(8192)
    raw = RawPKCS11(funclist_ptr=ctypes.addressof(table))
    raw._funcs["C_EncryptInit"] = lambda *_a: int(ck.CKR_MECHANISM_INVALID)
    mechanism = ck.CK_MECHANISM(ECB, None, 0)
    rv = raw.C_EncryptInit(1, ctypes.byref(mechanism), 2)
    with pytest.raises(CkrAssertionError) as caught:
        expect_rv(rv, ck.CKR_OK)
    assert (caught.value.called, caught.value.mechanism) == ("C_EncryptInit", ECB)
    assert caught.value.operation is None, "handlers that read ``operation`` must see no change"
    assert judge(caught.value, lambda _m: False) == (
        "skip",
        "C_EncryptInit: the token does not offer CKM_AES_ECB",
    )


def test_an_older_call_is_never_blamed() -> None:
    last_call.seen = (Asked("C_EncryptInit", ECB), int(ck.CKR_DEVICE_ERROR))
    with pytest.raises(CkrAssertionError) as caught:
        expect_rv(int(ck.CKR_MECHANISM_INVALID), ck.CKR_OK)
    assert caught.value.called is None and judge(caught.value, lambda _m: False) is None


def _probe_ends(exc: CkrAssertionError, offered: bool | None) -> BaseException:
    """What the parent raises for a probe process that ended with ``exc``."""
    from pkcs11_check.testcases._subprocess_result import assert_subprocess_completed

    stdout = refused_call_line(exc, offered) + "\n"
    with pytest.raises(BaseException) as caught:  # noqa: PT011 - pytest outcomes are not Exceptions
        assert_subprocess_completed(1, stdout, "Traceback", context="probe")
    return caught.value


def test_a_probe_process_hands_its_refusal_to_the_same_rule() -> None:
    report = _judge(_probe_ends(_error(ck.CKR_MECHANISM_INVALID), False))
    assert "does not offer CKM_AES_ECB" in report.longrepr[2]
    report = _judge(_probe_ends(_error(ck.CKR_MECHANISM_INVALID), True))
    assert "C_EncryptInit(CKM_AES_ECB) refused" in report.wasxfail
    report = _judge(_probe_ends(_error(ck.CKR_TEMPLATE_INCONSISTENT, "C_CreateObject", None), None))
    assert "refused" in report.wasxfail


@pytest.mark.parametrize("code", [ck.CKR_DEVICE_ERROR, ck.CKR_KEY_HANDLE_INVALID])
def test_a_fault_in_a_probe_process_stays_a_failure(code: int) -> None:
    ended = _probe_ends(_error(code), False)
    assert isinstance(ended, pytest.fail.Exception) and "exited" in str(ended)


@pytest.mark.parametrize("line", ["REFUSED_CALL:", "REFUSED_CALL:[]", 'REFUSED_CALL:{"rv": 1}'])
def test_a_broken_report_of_a_probe_process_is_ignored(line: str) -> None:
    assert refused_call_from(line) is None
    good = refused_call_line(_error(ck.CKR_MECHANISM_INVALID), False)
    assert refused_call_from(f"{good}\n{good}") is None


def _call(raw: RawPKCS11, rv: int, mechanism: int = ECB, key: int = 2) -> int:
    raw._funcs["C_VerifyInit"] = lambda *_a: int(rv)
    return int(raw.C_VerifyInit(1, ctypes.byref(ck.CK_MECHANISM(mechanism, None, 0)), key))


def _raw() -> RawPKCS11:
    raw = RawPKCS11(funclist_ptr=ctypes.addressof(table := ctypes.create_string_buffer(8192)))
    raw._table = table  # type: ignore[attr-defined]
    return raw


@pytest.mark.parametrize("listed", [False, True])
def test_a_token_without_a_mechanism_to_sign_twice_is_no_failure(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], listed: bool
) -> None:
    """The probe signs with AES-CMAC or HMAC. The parent names the one that was missing last."""
    raw, asked = _raw(), []

    def make_key(*args: Any) -> int:
        args[-1]._obj.value = 5
        return int(ck.CKR_OK)

    def sign(_sh: int, mechanism: Any, _key: int) -> int:
        asked.append(int(mechanism._obj.mechanism))
        return int(ck.CKR_MECHANISM_INVALID)

    def list_mechanisms(_slot: int, out: Any, count: Any) -> int:
        offered = [ck.CKM_AES_KEY_GEN, *([ck.CKM_SHA256_HMAC] if listed else [])]
        count._obj.value = len(offered)
        if out is not None:
            out[: len(offered)] = offered
        return int(ck.CKR_OK)

    raw._funcs.update(C_GenerateKey=make_key, C_SignInit=sign, C_GetMechanismList=list_mechanisms)

    def run_probe(_name: str, params: dict[str, Any], **_given: Any) -> SimpleNamespace:
        ctx = session.ProbeContext(raw, 1, 0, lambda: None, "m")
        with pytest.raises(CkrAssertionError) as refused:
            ckr_raw_state._run(ctx, params)
        session._emit_refused_call(raw, 0, refused.value)
        return SimpleNamespace(returncode=1, stdout=capsys.readouterr().out, stderr="Traceback")

    monkeypatch.setattr(test_ckr_raw_state, "run_probe", run_probe)
    monkeypatch.setattr(test_ckr_raw_state, "pin_from_config", lambda _config: None)
    with pytest.raises(CkrAssertionError) as ended:
        test_ckr_raw_state.TestOperationActive().test_double_sign_init(SimpleNamespace(module="m"))
    assert asked == [ck.CKM_AES_CMAC, ck.CKM_SHA256_HMAC]
    report = _judge(ended.value)
    assert report.outcome == "skipped"
    if listed:
        assert "C_SignInit(CKM_SHA256_HMAC) refused" in report.wasxfail
    else:
        assert "C_SignInit: the token does not offer CKM_SHA256_HMAC" in report.longrepr[2]


@pytest.mark.parametrize("code", sorted(REFUSAL_RVS))
def test_a_refusal_of_what_was_accepted_before_stays_a_failure(code: int) -> None:
    """State left behind by the module looks exactly like this."""
    raw = _raw()
    expect_rv(_call(raw, ck.CKR_OK), ck.CKR_OK)
    with pytest.raises(CkrAssertionError) as caught:
        expect_rv(_call(raw, code), ck.CKR_OK)
    assert _judge(caught.value, _session()).outcome == "failed" and not C.get_records()
    # Another mechanism was never accepted, and the next test starts without a past.
    with pytest.raises(CkrAssertionError) as caught:
        expect_rv(_call(raw, code, int(ck.CKM_AES_CBC)), ck.CKR_OK)
    assert _judge(caught.value, _session(int(ck.CKM_AES_CBC))).outcome == "skipped"


@pytest.mark.parametrize("code", sorted(REFUSAL_RVS))
@pytest.mark.parametrize("known", [True, False], ids=["known-key", "unknown-key"])
def test_a_module_that_stops_working_is_never_excused(code: int, known: bool) -> None:
    """The same kind of request worked in an earlier test: the same or a similar key."""
    raw = _raw()
    if known:
        known_state.key_facts.update({7: ("AES", 256), 8: ("AES", 256), 9: ("AES", 128)})
    expect_rv(_call(raw, ck.CKR_OK, key=7), ck.CKR_OK)
    for key, contradiction in ((7, True), (8, True), (9, not known)):
        if code in (ck.CKR_MECHANISM_INVALID, ck.CKR_FUNCTION_NOT_SUPPORTED):
            contradiction = True  # says nothing about the key
        with pytest.raises(CkrAssertionError) as caught:
            expect_rv(_call(raw, code, key=key), ck.CKR_OK)
        outcome = _judge(caught.value, _session()).outcome
        assert outcome == ("failed" if contradiction else "skipped"), key


def test_facts_about_a_key_end_with_the_key() -> None:
    raw = _raw()
    known_state.key_facts[7] = ("AES", 256)
    last_call.seen = None
    assert raw._invoke("C_DestroyObject", lambda *_a: 0, (1, 7), None, None, False) == 0
    assert 7 not in known_state.key_facts


def test_a_key_size_is_refused_the_same_way_whatever_came_before() -> None:
    """AES-128 only: AES-256 is refused, alone and after AES-128 was accepted."""
    codes = {16: int(ck.CKR_OK), 32: int(ck.CKR_KEY_SIZE_RANGE)}
    size = [0]
    raw: Any = SimpleNamespace(C_GenerateKey=lambda *_a: codes[size[0]])

    def generate(bits: int) -> CkrAssertionError | None:
        size[0] = bits // 8
        try:
            recipes.gen_aes_key(raw, 1, bits)
        except CkrAssertionError as exc:
            exc.called, exc.mechanism = "C_GenerateKey", int(ck.CKM_AES_KEY_GEN)
            return exc
        return None

    verdicts = []
    for before in ((), (128,), (128, 128)):
        for bits in before:
            assert generate(bits) is None
        refused = generate(256)
        assert refused is not None
        verdicts.append(_judge(refused, _session(int(ck.CKM_AES_KEY_GEN))).outcome)
    assert verdicts == ["skipped"] * 3
    codes[16] = int(ck.CKR_KEY_SIZE_RANGE)
    broken = generate(128)
    assert broken is not None
    assert _judge(broken, _session(int(ck.CKM_AES_KEY_GEN))).outcome == "failed"


def test_a_refusal_during_cleanup_does_not_replace_the_error_of_the_test() -> None:
    with pytest.raises(CkrAssertionError) as caught:
        try:
            raise AssertionError("wrong ciphertext")
        finally:
            last_call.seen = (Asked("C_EncryptInit", ECB), int(ck.CKR_MECHANISM_INVALID))
            expect_rv(int(ck.CKR_MECHANISM_INVALID), ck.CKR_OK)
    assert _judge(caught.value, _session()).outcome == "failed"


def test_a_code_judged_after_another_call_stays_a_failure() -> None:
    last_call.seen = (Asked("C_EncryptInit", ECB), int(ck.CKR_ARGUMENTS_BAD))
    with pytest.raises(CkrAssertionError) as caught:
        expect_rv(int(ck.CKR_ARGUMENTS_BAD), ck.CKR_OK, operation="C_Encrypt")
    assert _judge(caught.value, _session()).outcome == "failed"


@pytest.mark.parametrize("line", ["GUARD_OVERWRITTEN:32", "MATCH:0", "CKR:0x00000000"])
@pytest.mark.parametrize("first", [True, False])
def test_what_a_probe_reported_besides_the_refusal_is_not_dropped(line: str, first: bool) -> None:
    good = refused_call_line(_error(ck.CKR_MECHANISM_INVALID), False)
    assert refused_call_from(f"{good}\nP11_RV_TRACE_JSON:[]\n\n") is not None
    assert refused_call_from(f"{line}\n{good}" if first else f"{good}\n{line}") is None


_NOT_PERMITTED = int(ck.CKR_KEY_FUNCTION_NOT_PERMITTED)
_DIGESTS = {"C_DigestInit", "C_DigestXofInit", "C_DigestAtomic"}


def _refused_use(
    function: str | None = "C_EncryptInit",
    mechanism: int | None = ECB,
    origin: str | None = "C_GenerateKey",
) -> CkrAssertionError:
    exc = _error(_NOT_PERMITTED, function, mechanism)
    exc.key_made_by = origin
    return exc


@pytest.mark.parametrize("function", sorted(_DIGESTS))
def test_an_operation_without_a_key_is_never_excused_that_way(function: str) -> None:
    assert _judge(_refused_use(function), _session(ECB)).outcome == "failed"


@pytest.mark.parametrize(
    ("origin", "outcome"),
    [("C_GenerateKey", "skipped"), ("C_GenerateKeyPair", "skipped"), (None, "failed")]
    + [(name, "failed") for name in ("C_CreateObject", "C_UnwrapKey", "C_DeriveKey", "C_New")],
)
def test_only_a_key_that_the_module_generated_is_excused(origin: Any, outcome: str) -> None:
    """The module accepted the use in the template of an imported key: a broken promise."""
    assert _judge(_refused_use(origin=origin), _session(ECB)).outcome == outcome
    exc = refused_call_from(refused_call_line(_refused_use(origin=origin), True))
    assert (exc is not None) == (outcome == "skipped")


class _Token:
    """Keys 1 (generated), 2 (imported) and 3 (unknown); refuses the uses of ``refused``."""

    def __init__(self, refused: set[int]) -> None:
        self.raw = _raw()
        known_state.key_rules.clear()
        for key, origin in ((1, "C_GenerateKey"), (2, "C_CreateObject")):
            recipes._note_key(origin, key, {ck.CKA_KEY_TYPE: int(ck.CKK_AES), ck.CKA_ENCRYPT: True})

        def init(_session: Any, _mechanism: Any, key: int) -> int:
            return _NOT_PERMITTED if key in refused else 0

        def digest_init(*_a: Any) -> int:
            return _NOT_PERMITTED

        def output(_s: Any, _data: Any, length: int, _out: Any, out_len: Any) -> int:
            out_len._obj.value = length
            return 0

        self.raw._funcs.update(C_EncryptInit=init, C_DigestInit=digest_init, C_Encrypt=output)

    def outcome(self, key: int, *, direct: bool = False) -> str:
        """What becomes of a test that encrypts with ``key`` and destroys it afterwards.

        ``direct``: it calls the module itself, without the helper for a whole encryption.
        """
        try:
            if direct:
                mechanism = ck.CK_MECHANISM(ECB, None, 0)
                expect_rv(self.raw.C_EncryptInit(1, ctypes.byref(mechanism), key), ck.CKR_OK)
            else:
                recipes.encrypt_single(self.raw, 1, key, ECB, bytes(16))
        except CkrAssertionError as exc:
            known_state.forget_key(key)
            return str(_judge(exc, _session(ECB)).outcome)
        return "passed"


@pytest.mark.parametrize(
    ("refused", "order", "outcomes"),
    [
        ({2}, (2, 1), ["failed", "passed"]),  # refuses imported keys only, in both orders
        ({2}, (1, 2), ["passed", "failed"]),
        ({1}, (1, 2), ["skipped", "passed"]),  # an expected failure stays visible
        ({1}, (2, 1), ["passed", "failed"]),
        ({1, 2, 3}, (1, 2, 3), ["skipped", "failed", "failed"]),
    ],
)
@pytest.mark.parametrize("direct", [False, True])
def test_the_origin_of_the_key_decides(
    refused: set[int], order: tuple[int, ...], outcomes: list[str], direct: bool
) -> None:
    token = _Token(refused)
    assert [token.outcome(key, direct=direct) for key in order] == outcomes


def test_a_module_that_refuses_every_digest_fails() -> None:
    with pytest.raises(CkrAssertionError) as caught:
        recipes.digest_single(_Token(set()).raw, 1, int(ck.CKM_SHA256), b"data")
    assert _judge(caught.value, _session(int(ck.CKM_SHA256))).outcome == "failed"


@pytest.mark.parametrize("function", sorted(_STARTS_USE - _DIGESTS))
def test_a_use_of_keys_that_is_always_refused_is_recorded(function: str) -> None:
    report = _judge(_refused_use(function), _session(ECB))
    assert "CKR_KEY_FUNCTION_NOT_PERMITTED" in report.wasxfail
    (record,) = C.get_records()
    assert (record.outcome, record.reason) == ("xfail", "not_operational")
    assert (record.operation, record.mechanism) == (function, "CKM_AES_ECB")


@pytest.mark.parametrize("function", sorted(_MAKES_KEY) + ["C_Encrypt", "C_DecryptFinal"])
def test_only_the_start_of_a_use_may_be_refused_that_way(function: str) -> None:
    assert _judge(_refused_use(function), _session(ECB)).outcome == "failed"


def test_a_use_of_keys_that_worked_before_stays_a_failure() -> None:
    raw = _raw()
    assert _call(raw, 0, key=2) == 0
    with pytest.raises(CkrAssertionError) as caught:
        expect_rv(_call(raw, _NOT_PERMITTED, key=3), ck.CKR_OK)
    caught.value.key_made_by = "C_GenerateKey"
    assert _judge(caught.value, _session(ECB)).outcome == "failed"


def test_a_use_of_keys_that_worked_in_another_process_is_noted() -> None:
    """The verdict of this process rests on it, so the end of the run can correct it."""
    raw, notes = _raw(), []
    share_requests(notes.append)
    assert _call(raw, 0) == 0
    accepted = {note.get("accepted") for note in notes} - {None}
    ever_accepted.clear()  # what a new process knows
    for mechanism, known in ((ECB, True), (int(ck.CKM_AES_CBC), False)):
        notes.clear()
        assert _judge(_refused_use("C_VerifyInit", mechanism)).outcome == "skipped"
        assumed = {note.get("assumed_new") for note in notes} - {None}
        assert assumed and bool(assumed & accepted) is known


def test_a_use_with_an_unknown_mechanism_is_not_excused() -> None:
    assert _judge(_refused_use(mechanism=None)).outcome == "failed"


@pytest.mark.parametrize(
    ("rows", "outcome"),
    [
        ([["m", "C_EncryptInit", 0, 1, ECB]], "failed"),
        ([["m", "C_EncryptInit", _NOT_PERMITTED, 1, ECB]], "skipped"),
        ([["m", "C_EncryptInit", None, 1, ECB]], "skipped"),  # it never returned
        ([["m", "C_DecryptInit", 0, 1, ECB]], "skipped"),
        ([["m", "C_EncryptInit", 0, 1, int(ck.CKM_AES_CBC)]], "skipped"),
        ([["m", "C_EncryptInit", 0, 1]], "skipped"),
        ([[], "x", None, ["m", [], 0, 1, ECB], ["m", "C_EncryptInit", 0, 1, ECB]], "failed"),
        ("x", "skipped"),
        (None, "skipped"),
    ],
)
def test_a_use_of_keys_that_worked_in_a_probe_stays_a_failure(
    monkeypatch: pytest.MonkeyPatch, rows: Any, outcome: str
) -> None:
    """A probe has no access to the memory of the run, but it reports its calls."""

    class Probe:
        pid, returncode = 1, 0

        def __init__(self, *_a: Any, env: dict[str, str], **_k: Any) -> None:
            payload = json.dumps({"call_counters": rows})
            Path(env["_P11CHECK_SUBPROCESS_COVERAGE"]).write_text(payload, encoding="utf-8")

        def __enter__(self) -> Probe:
            return self

        def __exit__(self, *_a: Any) -> None:
            pass

        def communicate(self, timeout: Any = None) -> tuple[str, str]:
            return "", ""

    monkeypatch.setattr("pkcs11_check.testcases._probes.runner.subprocess.Popen", Probe)
    run_probe("_echo", {"module_path": "/x.so"})
    assert _judge(_refused_use(), _session(ECB)).outcome == outcome


@pytest.mark.parametrize("text", ["", "{", "[]", None])
def test_a_probe_without_a_report_tells_nothing(tmp_path: Path, text: str | None) -> None:
    path = tmp_path / "coverage.json"
    if text is not None:
        path.write_text(text, encoding="utf-8")
    note_uses_in_probe(str(path))
    assert not ever_accepted


def test_what_worked_in_a_probe_is_not_missing(tmp_path: Path) -> None:
    rows = [["m", "C_SignFinal", 0, 2, None], ["m", "C_SeedRandom", _NOT_PERMITTED, 1, None]]
    path = tmp_path / "coverage.json"
    path.write_text(json.dumps({"call_counters": rows}), encoding="utf-8")
    note_uses_in_probe(str(path))
    assert set(worked_in) == {"C_SignFinal"}
