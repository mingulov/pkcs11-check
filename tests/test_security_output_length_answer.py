"""CKR_BUFFER_TOO_SMALL for a buffer of the module's own length is no refusal."""

from __future__ import annotations

from types import SimpleNamespace
from typing import Any

import pytest

from pkcs11_check import classification
from pkcs11_check.raw.types_std import CKR_BUFFER_TOO_SMALL, CKR_FUNCTION_FAILED, CKR_OK
from pkcs11_check.testcases.security import test_api_security as subject
from tests._skip_assert import assert_runs, assert_xfails

NO_SKIP_OR_XFAIL = True


class _Module:
    """Answers the length query; the call with the buffer then ends with ``rv``."""

    def __init__(self, rv: int) -> None:
        self.rv = rv

    def _started(self, *_a: Any) -> int:
        return int(CKR_OK)

    C_EncryptInit = C_SessionCancel = _started

    def _output(self, *args: Any) -> int:
        buffer, length = args[-2], args[-1]._obj
        if buffer is None:
            length.value = 15
            return int(CKR_OK)
        return self.rv

    C_Encrypt = C_WrapKey = _output


def _session(rv: int) -> Any:
    classification.clear()
    return SimpleNamespace(raw=_Module(int(rv)), sh=1)


def _baseline(rs: Any) -> None:
    subject._table_baseline_or_xfail(rs, 5, label="table")


def _premise(rs: Any) -> None:
    subject._check_table_premise(rs, 5, "allowed_mechanisms_widen", label="table")


@pytest.mark.parametrize("step", [_baseline, _premise])
def test_wrong_length_answer_fails(step: Any) -> None:
    with pytest.raises(pytest.fail.Exception, match="C_Encrypt"):
        assert_runs(step, _session(CKR_BUFFER_TOO_SMALL))
    (record,) = classification.get_records()
    assert (record.reason, record.kind) == ("self_contradiction", "metadata")


@pytest.mark.parametrize("step", [_baseline, _premise])
def test_other_code_is_judged_as_before(step: Any) -> None:
    assert_xfails(step, _session(CKR_FUNCTION_FAILED), match="refused with CKR_FUNCTION_FAILED")


def test_wrong_length_of_a_wrapped_key_fails() -> None:
    with pytest.raises(pytest.fail.Exception, match="C_WrapKey"):
        assert_runs(
            subject._wrap_probe, _session(CKR_BUFFER_TOO_SMALL), 5, 6, subject._ECB_ROUTE.wrap
        )
