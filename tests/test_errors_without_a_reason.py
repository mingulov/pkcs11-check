"""CKR_FUNCTION_FAILED, a device error, a general error and a vendor code give no reason.

One rule holds for the four: after the module accepted the same request in the run, each of
them is a failure. Before that, a valid request that ends with one is an expected failure.
"""

from __future__ import annotations

from collections.abc import Iterator
from types import SimpleNamespace
from typing import Any

import pytest

from pkcs11_check import classification as C  # noqa: N812 - existing classification convention
from pkcs11_check.raw import known_state, recipes, rv
from pkcs11_check.raw import types_std as ck
from pkcs11_check.raw.rv import Asked, CkrAssertionError
from pkcs11_check.testcases import _well_formed as well_formed
from pkcs11_check.testcases import conftest as shared
from pkcs11_check.testcases._unjudged_refusal import (
    judge,
    refused_call_from,
    refused_call_line,
)
from pkcs11_check.testcases.security.conftest import require_accepted

NO_SKIP_OR_XFAIL = True
VENDOR = 0x80000010
NO_REASON = [
    int(ck.CKR_FUNCTION_FAILED),
    int(ck.CKR_DEVICE_ERROR),
    int(ck.CKR_GENERAL_ERROR),
    VENDOR,
]
#: A limit has codes of its own, and these keep their meaning.
OTHER = [int(ck.CKR_DEVICE_MEMORY), int(ck.CKR_SESSION_COUNT), int(ck.CKR_HOST_MEMORY), 0x1234]
_every = pytest.mark.parametrize("code", NO_REASON, ids=hex)


@pytest.fixture(autouse=True)
def _fresh() -> Iterator[None]:
    def forget() -> None:
        C.clear()
        rv.ever_accepted.clear()
        known_state.forget_everything()
        well_formed.reset_well_formed_cache()
        rv.last_call.seen = None

    forget()
    known_state.session_opened(1, 0, True)
    known_state.logged_in(1, int(ck.CKU_USER))
    yield
    forget()


class _Module:
    """Answers each call with the code that was set last."""

    def __init__(self) -> None:
        self.code = 0

    def __getattr__(self, name: str) -> Any:
        if not name.startswith("C_"):
            raise AttributeError(name)

        def call(*args: Any) -> int:
            mechanism = int(ck.CKM_AES_KEY_GEN) if name == "C_GenerateKey" else None
            rv.last_call.seen = (Asked(name, mechanism, whole=("a session",)), self.code)
            if not self.code and name in ("C_GenerateKey", "C_CreateObject"):
                args[-1]._obj.value = 7
            return self.code

        return call


def _error(module: _Module, code: int, request: str) -> CkrAssertionError:
    module.code = code
    with pytest.raises(CkrAssertionError) as caught:
        _send(module, request)
    return caught.value


def _send(module: Any, request: str) -> None:
    if request == "C_GenerateKey":
        recipes.gen_aes_key(module, 1, 256)
    elif request == "C_CreateObject":
        recipes.import_secret_key(module, 1, ck.CKK_AES, bytes(range(16)))
    else:
        asked = Asked(request, int(ck.CKM_AES_ECB), (("AES", 256),), (), ("the key", "a session"))
        code = module.code
        rv.last_call.seen = (asked, code)
        if not code:
            rv.note_accepted(asked)
        rv.expect_rv(code, ck.CKR_OK, operation=request)


_requests = pytest.mark.parametrize("request_", ["C_GenerateKey", "C_CreateObject", "C_SignInit"])


def _recorded(exc: CkrAssertionError) -> str:
    """The outcome after a helper called it "advertised but not operational"."""
    C.clear()
    try:
        raise exc
    except CkrAssertionError as caught:
        shared_list = (ck.CKR_FUNCTION_FAILED, ck.CKR_DEVICE_ERROR, ck.CKR_GENERAL_ERROR)
        with pytest.raises((pytest.fail.Exception, pytest.xfail.Exception)):
            shared.xfail_if_known_ckr(caught, shared_list, "not operational")
    return C.get_records()[-1].outcome


@_every
@pytest.mark.parametrize("request_", ["C_GenerateKey", "C_SignInit"])
def test_the_same_request_was_accepted(request_: str, code: int) -> None:
    module = _Module()
    assert _recorded(_error(module, code, request_)) == "xfail"
    module.code = 0
    _send(module, request_)
    assert _recorded(_error(module, code, request_)) == "fail"
    assert "accepted the same request earlier" in C.get_records()[-1].summary


@_every
@_requests
def test_a_request_that_no_test_judges(request_: str, code: int) -> None:
    module = _Module()
    verdict = judge(_error(module, code, request_), lambda _mechanism: False)
    assert verdict is not None and verdict[0] == "xfail"
    assert rv.refusal_name(code) in verdict[1]
    module.code = 0
    _send(module, request_)
    assert judge(_error(module, code, request_), lambda _mechanism: True) is None


@pytest.mark.parametrize("code", OTHER, ids=hex)
@_requests
def test_a_code_with_a_meaning_keeps_it(request_: str, code: int) -> None:
    module = _Module()
    assert judge(_error(module, code, request_), lambda _mechanism: True) is None
    module.code = 0
    _send(module, request_)
    assert not _error(module, code, request_).contradicts
    assert not rv.gives_no_reason(code)


@_every
def test_no_reason_is_not_the_same_question_as_a_refusal(code: int) -> None:
    assert rv.gives_no_reason(code)
    assert rv.is_refusal(code) is (code == VENDOR)


@_every
@pytest.mark.parametrize("function", ["C_Encrypt", "C_Login", "C_GetAttributeValue"])
def test_what_every_module_must_serve(function: str, code: int) -> None:
    rv.last_call.seen = (Asked(function, None), code)
    with pytest.raises(CkrAssertionError) as caught:
        rv.expect_rv(code, ck.CKR_OK, operation=function)
    assert judge(caught.value, lambda _mechanism: True) is None


@_every
def test_an_iv_that_the_module_may_dislike(code: int) -> None:
    """The data of the parameter are not compared, and only a vendor code may mean them."""
    asked = Asked("C_EncryptInit", 1, (("AES", 256),), (16,), ("key", "session"), has_data=True)
    rv.note_accepted(asked)
    rv.last_call.seen = (asked, code)
    with pytest.raises(CkrAssertionError) as caught:
        rv.expect_rv(code, ck.CKR_OK)
    assert caught.value.contradicts is not rv.is_vendor_defined_ckr(code)


@_every
def test_other_parameters_are_another_request(code: int) -> None:
    """A module may take one salt length and refuse the next."""
    rv.note_accepted(Asked("C_SignInit", 1, (("RSA", 2048),), (16, (32,)), ("key", "session")))
    other = Asked("C_SignInit", 1, (("RSA", 2048),), (16, (20,)), ("key", "session"))
    assert not rv.was_accepted(other, code)
    assert rv.was_accepted(other._replace(params=(16, (32,))), code)


@_every
def test_a_probe_hands_it_to_the_same_rule(code: int) -> None:
    exc = _error(_Module(), code, "C_SignInit")
    told = refused_call_from(refused_call_line(exc, None))
    assert told is not None
    verdict = judge(told, lambda _mechanism: True)
    assert verdict is not None and verdict[0] == "xfail"


@_every
def test_a_control_request(code: int) -> None:
    """The refusal of a bad request shows nothing then, but the module is not blamed."""
    with pytest.raises(pytest.xfail.Exception):
        well_formed.judge_valid_request(code, "a control", "C_GenerateKey")
    with pytest.raises(pytest.xfail.Exception):
        require_accepted(code, "C_GenerateKey", context="a control")


@_every
def test_a_mark_of_the_test_does_not_replace_that_of_the_recipe(code: int) -> None:
    """The recipe knows the whole request, and the test adds what it calls the same."""
    module = _Module()
    _send(module, "C_GenerateKey")
    module.code = code
    with pytest.raises(CkrAssertionError) as caught:
        with well_formed.remembered_request(1, "a new name for it"):
            recipes.gen_aes_key(module, 1, 256)  # type: ignore[arg-type]
    assert caught.value.contradicts


@_every
def test_a_skip_needs_a_reason(code: int) -> None:
    with pytest.raises(pytest.xfail.Exception):
        shared.skip_refused(code, "no such key", label="a key", operation="C_GenerateKey")
    with pytest.raises(pytest.skip.Exception):
        shared.skip_refused(
            int(ck.CKR_KEY_SIZE_RANGE), "no such key", label="a key", operation="C_GenerateKey"
        )


@_every
def test_a_start_that_a_test_judges(code: int) -> None:
    session = SimpleNamespace(
        sh=1, has_mechanism=lambda _name: True, has_mechanism_flag=lambda *_a: True
    )

    def start(answer: int) -> None:
        asked = Asked("C_SignInit", int(ck.CKM_AES_CMAC), ("key",), (), ("key", "session"))
        rv.last_call.seen = (asked, answer)
        if not answer:
            rv.note_accepted(asked)
        well_formed.judge_valid_start(session, answer, "C_SignInit", int(ck.CKM_AES_CMAC))

    with pytest.raises(pytest.xfail.Exception):
        start(code)
    start(0)
    with pytest.raises(pytest.fail.Exception, match="accepted the same request"):
        start(code)
