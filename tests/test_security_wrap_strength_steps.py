"""A refused step of the wrap-strength notes is a skip; an error of the module is a failure."""

from __future__ import annotations

from types import SimpleNamespace
from typing import Any

import pytest

from pkcs11_check import classification
from pkcs11_check.raw import rv as rv_module
from pkcs11_check.raw import types_std as t
from pkcs11_check.raw.rv import CkrAssertionError
from pkcs11_check.testcases._unjudged_refusal import judge
from pkcs11_check.testcases.security import test_api_security as subject
from tests._skip_assert import assert_runs, assert_skips

NO_SKIP_OR_XFAIL = True

_TESTS = ("test_aes256_wrapped_under_aes128_note", "test_aes256_wrapped_under_ecb_note")
_STEPS = ("wrapping key", "target key", "wrap")
_tests = pytest.mark.parametrize("name", _TESTS)
_steps = pytest.mark.parametrize("step", _STEPS)
_KIND = ("a request of the notes",)


def _run(
    monkeypatch: pytest.MonkeyPatch, name: str, step: str, rv: int, *, before: bool = False
) -> tuple[Any, Any]:
    """Return the test and its session; ``step`` is answered with ``rv``.

    ``before`` tells whether the module accepted the same request earlier.
    """
    classification.clear()

    def refuse(here: str, function: str) -> None:
        if here == step and rv:
            error = CkrAssertionError(f"{function}: refused", rv, function)
            error.wanted_ok = True
            if before:
                rv_module.ever_accepted.add(_KIND)
            error.set_contradicts(_KIND)
            raise error

    def generate(_raw: Any, _sh: int, bits: int, **_k: Any) -> int:
        refuse("wrapping key" if bits == 128 else "target key", "C_GenerateKey")
        return bits

    def wrap(*_args: Any, **_kwargs: Any) -> bytes:
        refuse("wrap", "C_WrapKey")
        return b"blob"

    monkeypatch.setattr(subject, "_raw_gen_aes_key", generate)
    monkeypatch.setattr(subject, "wrap_key", wrap)
    monkeypatch.setattr(subject, "destroy_quietly", lambda *_a: None)
    monkeypatch.setattr(subject, "require_operational_aes_keygen", lambda _rs: None)
    session = SimpleNamespace(raw=object(), sh=1, has_mechanism=lambda _name: True)
    return getattr(subject.TestWrapStrengthDowngrade(), name), session


@_tests
def test_a_finished_wrap_passes_with_the_note(monkeypatch: pytest.MonkeyPatch, name: str) -> None:
    assert_runs(*_run(monkeypatch, name, "none", 0))


@_tests
@_steps
@pytest.mark.parametrize(
    "rv", [t.CKR_MECHANISM_INVALID, t.CKR_KEY_NOT_WRAPPABLE, t.CKR_KEY_SIZE_RANGE]
)
def test_a_missing_capability_is_a_skip(
    monkeypatch: pytest.MonkeyPatch, name: str, step: str, rv: int
) -> None:
    assert_skips(*_run(monkeypatch, name, step, int(rv)))


@_tests
@_steps
@pytest.mark.parametrize(
    ("rv", "verdict"),
    [
        (t.CKR_DEVICE_ERROR, "fail"),
        (t.CKR_GENERAL_ERROR, "fail"),
        (t.CKR_FUNCTION_FAILED, "fail"),
        (0x80000123, "xfail"),
        (0x1234, "fail"),
    ],
)
def test_an_error_of_the_module_goes_to_the_common_rule(
    monkeypatch: pytest.MonkeyPatch, name: str, step: str, rv: int, verdict: str
) -> None:
    test, session = _run(monkeypatch, name, step, int(rv))
    with pytest.raises(CkrAssertionError) as caught:
        test(session)
    judged = judge(caught.value, lambda _mechanism: True)
    assert (judged[0] if judged else "fail") == verdict


@_tests
@_steps
def test_a_refusal_of_what_the_module_accepted_before_goes_to_the_common_rule(
    monkeypatch: pytest.MonkeyPatch, name: str, step: str
) -> None:
    monkeypatch.setattr(rv_module, "ever_accepted", set())
    test, session = _run(monkeypatch, name, step, int(t.CKR_MECHANISM_INVALID), before=True)
    with pytest.raises(CkrAssertionError):
        test(session)
