"""An asynchronous function that finds an operation although none was started."""

from __future__ import annotations

from types import SimpleNamespace
from typing import Any

import pytest

from pkcs11_check import classification
from pkcs11_check.raw import types_std as ck
from pkcs11_check.testcases.test_remaining_gaps import TestAsyncLifecycle as AsyncTests

FUNCTIONS = {
    "C_AsyncComplete": "test_async_complete_no_active_operation",
    "C_AsyncJoin": "test_async_join_no_active_operation",
    "C_AsyncGetID": "test_async_get_id_no_active_operation",
}


def _run(function: str, rv: int) -> None:
    classification.clear()
    raw = SimpleNamespace(
        **{function: lambda *_args: int(rv)}, available_function_names=lambda: set(FUNCTIONS)
    )
    rs: Any = SimpleNamespace(raw=raw, sh=1)
    getattr(AsyncTests(), FUNCTIONS[function])(rs)


@pytest.mark.parametrize("function", FUNCTIONS)
@pytest.mark.parametrize("rv", [ck.CKR_OK, ck.CKR_PENDING, 0x7654321])
def test_success_without_an_operation_is_a_contradiction(function: str, rv: int) -> None:
    with pytest.raises(pytest.fail.Exception, match=function):
        _run(function, rv)
    (record,) = classification.get_records()
    assert record.reason == "self_contradiction"


@pytest.mark.parametrize("function", FUNCTIONS)
@pytest.mark.parametrize(
    "rv",
    [
        ck.CKR_ARGUMENTS_BAD,
        ck.CKR_OPERATION_NOT_INITIALIZED,
        ck.CKR_SAVED_STATE_INVALID,
        ck.CKR_FUNCTION_NOT_SUPPORTED,
        ck.CKR_SESSION_ASYNC_NOT_SUPPORTED,
    ],
)
def test_a_refusal_is_right(function: str, rv: int) -> None:
    _run(function, rv)
    assert not classification.get_records()
