"""Clean refusals of an import, a copy and a changed attribute have their own codes.

A token may take one key size, one curve or one parameter set only, and its policy may forbid
copies and changes. A correct token says so with these codes, so a test that needs the step ends
as an expected failure. After the same request was accepted it is a failure.
"""

from __future__ import annotations

from collections.abc import Callable, Iterator
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from pkcs11_check import classification as C  # noqa: N812 - existing classification convention
from pkcs11_check.raw import known_state, recipes, rv
from pkcs11_check.raw import types_std as ck
from pkcs11_check.raw.known_state import ObjectFacts
from pkcs11_check.testcases import _parameter_sets
from pkcs11_check.testcases import test_access_control as access_control
from pkcs11_check.testcases._unjudged_refusal import judge
from pkcs11_check.testcases.conftest import xfail_if_known_ckr
from tests.test_run_memory import _accepted_before, _another_process, _raw
from tests.test_unnamed_refusals import outcome

NO_SKIP_OR_XFAIL = True

AES_KEY = ObjectFacts(int(ck.CKO_SECRET_KEY), int(ck.CKK_AES), False, True, None, True)
PUBLIC_KEY = ObjectFacts(int(ck.CKO_PUBLIC_KEY), int(ck.CKK_RSA), False, False, None, True)
NEW_LABEL = {ck.CKA_LABEL: "after"}


@pytest.fixture(autouse=True)
def _fresh() -> Iterator[None]:
    C.clear()
    _another_process(None)
    known_state.object_facts.update({7: AES_KEY, 8: PUBLIC_KEY})
    yield
    C.clear()
    rv.ever_accepted.clear()
    known_state.forget_everything()


def _answers(code: int) -> Any:
    """A module whose copies and changes all return ``code``, below the real call layer."""
    raw = _raw()

    def function(name: str) -> Callable[..., int]:
        return lambda *args: raw._invoke(name, lambda *_a: int(code), args, None, None, False)

    return SimpleNamespace(
        C_CopyObject=function("C_CopyObject"),
        C_SetAttributeValue=function("C_SetAttributeValue"),
    )


def _copy(code: int, handle: int = 7, attrs: dict[Any, Any] | None = None) -> Any:
    return _error(lambda: recipes.copy_object(_answers(code), 1, handle, attrs))


def _change(code: int, handle: int = 7, attrs: dict[Any, Any] | None = None) -> Any:
    return _error(lambda: recipes.set_attributes(_answers(code), 1, handle, attrs or NEW_LABEL))


def _error(call: Callable[[], object]) -> Any:
    try:
        call()
    except rv.CkrAssertionError as exc:
        return exc
    return None


def _verdict(exc: Any) -> str:
    found = judge(exc, lambda _mechanism: None)
    return "fail" if found is None else found[0]


ALLOWED = [
    (_copy, ck.CKR_ACTION_PROHIBITED),
    (_copy, ck.CKR_ATTRIBUTE_READ_ONLY),
    (_change, ck.CKR_ACTION_PROHIBITED),
    (_change, ck.CKR_ATTRIBUTE_READ_ONLY),
    (_change, 0x80000010),
    (_copy, ck.CKR_OPERATION_NOT_VALIDATED),
    (_change, ck.CKR_OPERATION_NOT_VALIDATED),
]


@pytest.mark.parametrize(("ask", "code"), ALLOWED)
def test_a_policy_that_forbids_copies_or_changes_is_an_expected_failure(
    ask: Callable[..., Any], code: int
) -> None:
    assert _verdict(ask(code)) == "xfail"
    (record,) = C.get_records()
    assert (record.reason, record.outcome) == ("not_operational", "xfail")


@pytest.mark.parametrize(("ask", "code"), ALLOWED)
def test_the_same_request_accepted_before_makes_it_a_failure(
    ask: Callable[..., Any], code: int
) -> None:
    assert ask(ck.CKR_OK) is None
    known_state.object_facts[7] = AES_KEY
    assert _verdict(ask(code)) == "fail" and not C.get_records()


@pytest.mark.parametrize(("ask", "code"), ALLOWED)
def test_an_earlier_file_that_had_it_accepted_counts(
    ask: Callable[..., Any], code: int, tmp_path: Path
) -> None:
    for answer in (ck.CKR_OK, code):
        _another_process(tmp_path)
        known_state.object_facts[7] = AES_KEY
        refused = ask(answer)
    assert _accepted_before(tmp_path, refused)


@pytest.mark.parametrize("ask", [_copy, _change])
def test_another_object_or_attribute_is_another_request(ask: Callable[..., Any]) -> None:
    """A policy may forbid a copy of a secret key and allow one of a public key."""
    assert ask(ck.CKR_OK, 8) is None
    assert _verdict(ask(ck.CKR_ACTION_PROHIBITED, 7)) == "xfail"
    assert _verdict(ask(ck.CKR_ACTION_PROHIBITED, 8, {ck.CKA_WRAP_WITH_TRUSTED: True})) == "xfail"


@pytest.mark.parametrize("ask", [_copy, _change])
def test_an_object_that_is_not_known_is_not_excused_after_a_success(
    ask: Callable[..., Any],
) -> None:
    known_state.object_facts.clear()
    assert ask(ck.CKR_OK) is None
    assert _verdict(ask(ck.CKR_ATTRIBUTE_READ_ONLY)) == "fail"


@pytest.mark.parametrize(
    "code", [ck.CKR_ARGUMENTS_BAD, ck.CKR_TEMPLATE_INCONSISTENT, ck.CKR_DEVICE_ERROR, 0x1234]
)
def test_any_other_error_of_a_valid_change_stays_a_failure(code: int) -> None:
    assert _verdict(_change(code)) == "fail"


@pytest.mark.parametrize("function", ["C_DestroyObject", "C_GenerateKey", "C_EncryptInit"])
def test_the_policy_code_is_none_of_other_functions(function: str) -> None:
    """The standard: only copies, changes and C_DestroyObject return it. A test must clean up."""
    exc = rv.CkrAssertionError("refused", int(ck.CKR_ACTION_PROHIBITED), function)
    exc.wanted_ok = True
    assert _verdict(exc) == "fail"


SIZES = [
    ck.CKR_KEY_SIZE_RANGE,
    ck.CKR_CURVE_NOT_SUPPORTED,
    ck.CKR_DOMAIN_PARAMS_INVALID,  # "Invalid or unsupported domain parameters"
    ck.CKR_OPERATION_NOT_VALIDATED,
]


def _import(code: int, value: bytes = b"\x01" * 24) -> Any:
    raw: Any = SimpleNamespace(C_CreateObject=lambda *_a: int(code))
    return _error(lambda: recipes.import_secret_key(raw, 1, ck.CKK_AES, value))


@pytest.mark.parametrize("code", SIZES)
def test_an_import_refused_for_size_or_curve_is_an_expected_failure(
    code: int,
) -> None:
    assert _verdict(_import(code)) == "xfail"
    _another_process(None)
    assert _import(ck.CKR_OK) is None
    assert _verdict(_import(code)) == "fail"


@pytest.mark.parametrize("judged", ["by the run", "by the test"])
@pytest.mark.parametrize(
    ("function", "state", "wanted"),
    [
        ("C_GenerateKeyPair", "", "skip"),
        ("C_CreateObject", "", "skip"),
        ("C_UnwrapKey", "", "skip"),
        ("C_GenerateKeyPair", "no set works", "xfail"),
        ("C_EncapsulateKey", "", "xfail"),
        ("C_DecapsulateKey", "", "xfail"),
        ("C_GenerateKeyPair", "worked before", "fail"),
    ],
)
def test_a_parameter_set_that_the_token_lacks(
    function: str, state: str, wanted: str, judged: str
) -> None:
    """Skipped, unless the token has none of the sets, or finds out only after it made the key."""
    code = int(ck.CKR_PARAMETER_SET_NOT_SUPPORTED)
    exc = rv.CkrAssertionError("refused", code, function)
    exc.wanted_ok = True
    exc.accepted_before = state == "worked before"
    if state == "no set works":
        _parameter_sets.note_none_works(exc)
    if judged == "by the run":
        assert _verdict(exc) == wanted
        return
    outcome = pytest.skip.Exception if wanted == "skip" else pytest.xfail.Exception
    with pytest.raises(outcome):
        try:
            raise exc
        except rv.CkrAssertionError as refused:
            xfail_if_known_ckr(refused, (code,), "key of a set")


@pytest.mark.parametrize("function", ["C_GenerateKey", "C_SignInit", "C_EncryptInit", "C_WrapKey"])
def test_a_validation_policy_is_an_expected_failure(function: str) -> None:
    """Any function may return it: a validated token refuses SHA-1 signatures or small keys."""
    exc = rv.CkrAssertionError("refused", int(ck.CKR_OPERATION_NOT_VALIDATED), function)
    exc.wanted_ok = True
    assert _verdict(exc) == "xfail"
    exc.accepted_before = True
    assert _verdict(exc) == "fail"


@pytest.mark.parametrize(
    ("code", "before", "verdict"),
    [
        (ck.CKR_ACTION_PROHIBITED, False, "xfail"),
        (ck.CKR_ATTRIBUTE_READ_ONLY, False, "xfail"),
        (ck.CKR_ACTION_PROHIBITED, True, "fail"),
        (ck.CKR_DEVICE_ERROR, False, "fail"),
    ],
)
def test_a_key_that_says_it_can_be_modified_and_is_refused(
    monkeypatch: pytest.MonkeyPatch, code: int, before: bool, verdict: str
) -> None:
    """The object says yes and the token says no: its policy may do that, but it is told."""

    def refuse(*_a: Any) -> None:
        exc = rv.CkrAssertionError("refused", int(code), "C_SetAttributeValue")
        exc.wanted_ok, exc.accepted_before = True, before
        raise exc

    monkeypatch.setattr(access_control, "_gen_access_control_aes_key", lambda *_a, **_k: 7)
    monkeypatch.setattr(
        access_control, "read_attributes", lambda *_a, **_k: {ck.CKA_MODIFIABLE: True}
    )
    monkeypatch.setattr(access_control, "set_attributes", refuse)
    monkeypatch.setattr(access_control, "destroy_quietly", lambda *_a: None)
    test: Any = access_control.TestModifiableAttribute()
    rs: Any = SimpleNamespace(raw=None, sh=1)
    assert outcome(lambda: test.test_modifiable_key_label_changeable(rs)) == verdict
    if verdict == "xfail":
        (record,) = C.get_records()
        assert record.reason == "honest_deviation" and "CKA_MODIFIABLE" in record.summary
