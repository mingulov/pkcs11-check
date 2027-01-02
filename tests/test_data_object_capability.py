"""Focused CKO_DATA capability-probe classification regressions."""

from __future__ import annotations

from types import SimpleNamespace

import pytest

from pkcs11_check import classification
from pkcs11_check.raw.rv import CkrAssertionError
from pkcs11_check.raw.types_std import (
    CKR_ARGUMENTS_BAD,
    CKR_ATTRIBUTE_VALUE_INVALID,
    CKR_GENERAL_ERROR,
    CKR_TEMPLATE_INCOMPLETE,
    CKR_TEMPLATE_INCONSISTENT,
)
from pkcs11_check.testcases import conftest as testcase_conftest
from pkcs11_check.testcases import (
    test_access_levels,
    test_data_objects,
    test_object_visibility,
    test_private_object_access,
)
from tests._skip_assert import assert_skips


@pytest.mark.parametrize("rv", [CKR_ARGUMENTS_BAD, CKR_TEMPLATE_INCONSISTENT])
def test_valid_data_probe_clean_class_refusal_skips(
    monkeypatch: pytest.MonkeyPatch, rv: int
) -> None:
    monkeypatch.setattr(
        "pkcs11_check.raw.recipes.create_object",
        lambda *_args, **_kwargs: (_ for _ in ()).throw(CkrAssertionError("refused", int(rv))),
    )

    assert_skips(
        testcase_conftest.skip_if_data_objects_unsupported,
        SimpleNamespace(raw=object(), sh=1),
        match="does not support CKO_DATA",
    )


def test_data_probe_unrelated_error_propagates(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(
        "pkcs11_check.raw.recipes.create_object",
        lambda *_args, **_kwargs: (_ for _ in ()).throw(
            CkrAssertionError("unexpected", int(CKR_GENERAL_ERROR))
        ),
    )

    with pytest.raises(CkrAssertionError, match="unexpected"):
        testcase_conftest.skip_if_data_objects_unsupported(SimpleNamespace(raw=object(), sh=1))


_TOOLS = {
    "visibility": (
        test_object_visibility,
        "_raw_create_object",
        lambda rs: test_object_visibility._create_data_obj(rs.raw, 1, "l", b"v", token=True),
    ),
    "access levels": (
        test_access_levels,
        "create_object",
        lambda rs: test_access_levels._create_access_data_object(rs, 1, {}),
    ),
    "private access": (
        test_private_object_access,
        "create_object",
        lambda rs: test_private_object_access._create(rs, "data", "l"),
    ),
}


@pytest.mark.parametrize("tool", _TOOLS)
def test_an_object_that_is_only_a_tool_is_no_finding(
    monkeypatch: pytest.MonkeyPatch, tool: str
) -> None:
    """ "A token need not keep every class": each test that needs one blamed the module again."""
    module, name, make = _TOOLS[tool]
    refusal = CkrAssertionError("", int(CKR_ATTRIBUTE_VALUE_INVALID), "C_CreateObject")

    def refuse(*_args: object, **_more: object) -> int:
        raise refusal

    monkeypatch.setattr(module, name, refuse)
    rs = SimpleNamespace(raw=object(), sh=1, slot_id=1)
    assert_skips(make, rs, match="makes no data object like this")
    assert classification.get_records() == []

    # It made the same object before, or the code says something else: that is a finding.
    refusal.accepted_before = True
    with pytest.raises(pytest.xfail.Exception):
        make(rs)
    refusal = CkrAssertionError("", int(CKR_TEMPLATE_INCOMPLETE), "C_CreateObject")
    with pytest.raises(pytest.xfail.Exception):
        make(rs)


def test_the_test_of_data_objects_keeps_the_finding(monkeypatch: pytest.MonkeyPatch) -> None:
    def refuse(*_args: object, **_more: object) -> int:
        raise CkrAssertionError("", int(CKR_ATTRIBUTE_VALUE_INVALID), "C_CreateObject")

    monkeypatch.setattr(test_data_objects, "create_object", refuse)
    monkeypatch.setattr(test_data_objects, "raw_open_session", lambda *_a: 1)
    monkeypatch.setattr(test_data_objects, "close_session_quietly", lambda *_a: None)
    monkeypatch.setattr(test_data_objects, "skip_if_token_write_protected", lambda *_a: None)
    monkeypatch.setattr(test_data_objects, "get_pin_bytes", lambda _config: None)
    with pytest.raises(pytest.xfail.Exception, match="reject token=True"):
        test_data_objects.TestDataObjectToken().test_token_data_object_survives_session(
            SimpleNamespace(raw=object(), sh=1, slot_id=1), None
        )
