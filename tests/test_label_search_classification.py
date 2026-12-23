"""Verdicts of the label search and certificate label tests, with a scripted module."""

from __future__ import annotations

from typing import Any

import pytest

from pkcs11_check import classification as C  # noqa: N812
from pkcs11_check.raw.types_std import (
    CKA_LABEL,
    CKA_TOKEN,
    CKR_ATTRIBUTE_READ_ONLY,
    CKR_FUNCTION_FAILED,
    CKR_OK,
    CKR_TOKEN_WRITE_PROTECTED,
)
from pkcs11_check.testcases import test_search
from pkcs11_check.testcases.x509 import conftest as x509_helpers
from pkcs11_check.testcases.x509 import test_lifecycle
from tests._scripted_objects import Attributes, ObjectStore, parse, session
from tests._skip_assert import assert_skips

NO_SKIP_OR_XFAIL = True

_LABEL = int(CKA_LABEL)


class _Module(ObjectStore):
    made_token_object = False

    def matches(self, wanted: Attributes) -> list[int]:
        found = super().matches(wanted)
        label = wanted.get(_LABEL, b"")
        if self.fault == "label_ignored":
            return list(self.objects)
        if self.fault == "prefix_matches":
            return [h for h, a in self.objects.items() if a[_LABEL].startswith(label)]
        if self.fault == "label_cut":
            return [h for h, a in self.objects.items() if label.startswith(a[_LABEL])]
        if self.fault == "found_twice":
            return found * 2
        if self.fault == "found_never":
            return []
        return found

    def add(self, attributes: Attributes, out: Any, operation: str) -> int:
        token = attributes.get(int(CKA_TOKEN)) == b"\1"
        self.made_token_object |= token
        # The probe for certificate storage has no label.
        labelled = int(CKA_LABEL) in attributes
        faults = ("write_protected", "no_flag") if token else ("session_write_protected",)
        if labelled and self.fault in faults:
            return int(CKR_TOKEN_WRITE_PROTECTED)
        return super().add(attributes, out, operation)

    def C_FindObjectsInit(self, session: int, template: object, count: int) -> int:  # noqa: N802
        if self.fault == "search_refused":
            return int(CKR_FUNCTION_FAILED)
        return super().C_FindObjectsInit(session, template, count)

    def C_SetAttributeValue(  # noqa: N802
        self, session: int, handle: int, template: object, count: int
    ) -> int:
        if self.fault == "change_read_only":
            return int(CKR_ATTRIBUTE_READ_ONLY)
        if self.fault == "change_other_code":
            return int(CKR_FUNCTION_FAILED)
        if self.fault == "change_ignored":
            return int(CKR_OK)
        if self.fault == "change_not_searchable":
            new = parse(template, count)[_LABEL]
            self.matches = lambda wanted: [] if wanted == {_LABEL: new} else [handle]  # type: ignore[method-assign]
        return super().C_SetAttributeValue(session, handle, template, count)


def _search(fault: str) -> None:
    C.clear()
    module = _Module(fault)
    try:
        test_search.TestObjectSearch().test_label_search_returns_each_key_exactly_once(
            session(module)
        )
    finally:
        assert not module.objects
    assert not C.get_records()


def _change(fault: str, token: bool) -> None:
    C.clear()
    x509_helpers._CERT_STORAGE_SUPPORTED.clear()
    module = _Module(fault)
    try:
        test_lifecycle.TestCertificateLifecycle().test_cert_label_change_takes_effect(
            session(module), x509_helpers._canonical_self_signed_cert_der(), "3.2", token
        )
        assert module.made_token_object == token
    finally:
        x509_helpers._CERT_STORAGE_SUPPORTED.clear()
        assert not module.objects
    assert not C.get_records()


def test_correct_module_passes() -> None:
    _search("")


@pytest.mark.parametrize(
    ("fault", "reasons"),
    [
        ("label_ignored", ["self_contradiction"] * 2),
        ("prefix_matches", ["self_contradiction"]),
        ("label_cut", ["self_contradiction"]),
        ("found_twice", ["self_contradiction"] * 2),
        ("found_never", ["self_contradiction"] * 2),
        ("search_refused", ["not_operational"] * 2),
    ],
)
def test_one_search_fault(fault: str, reasons: list[str]) -> None:
    with pytest.raises((pytest.fail.Exception, pytest.xfail.Exception)):
        _search(fault)
    assert [record.reason for record in C.get_records()] == reasons


def test_no_token_certificate_on_a_write_protected_token() -> None:
    _change("write_protected", False)
    assert_skips(_change, "write_protected", True, match="write-protected")
    with pytest.raises(pytest.xfail.Exception):
        _change("session_write_protected", False)


def test_a_token_that_only_says_it_is_write_protected_is_not_skipped() -> None:
    with pytest.raises(pytest.xfail.Exception):
        _change("no_flag", True)


@pytest.mark.parametrize("token", [False, True])
@pytest.mark.parametrize("fault", ["", "change_read_only"])
def test_label_change_or_clean_refusal_passes(fault: str, token: bool) -> None:
    _change(fault, token)


@pytest.mark.parametrize(
    ("fault", "reasons"),
    [
        ("change_ignored", ["self_contradiction"] * 3),
        ("change_not_searchable", ["self_contradiction"] * 2),
        ("label_ignored", ["self_contradiction"]),
        ("change_other_code", ["nonspec_reject"]),
        ("search_refused", ["not_operational"] * 2),
    ],
)
def test_one_label_change_fault(fault: str, reasons: list[str]) -> None:
    with pytest.raises((pytest.fail.Exception, pytest.xfail.Exception)):
        _change(fault, False)
    assert [record.reason for record in C.get_records()] == reasons
