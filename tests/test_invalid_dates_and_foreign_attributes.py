"""A date that is no date, and an attribute of another class, with faulty modules."""

from __future__ import annotations

from typing import Any

import pytest

from pkcs11_check import classification as C  # noqa: N812
from pkcs11_check import compliance
from pkcs11_check.raw import known_state
from pkcs11_check.raw import types_std as ck
from pkcs11_check.raw.pack import attr_auto
from pkcs11_check.testcases import test_attribute_fuzz as fuzz
from pkcs11_check.testcases._new_object_calls import CALLS
from tests._scripted_objects import (
    Attributes,
    KeyMakingStore,
    parse,
    session,
    through_the_call_layer,
)
from tests.test_unnamed_refusals import outcome

NO_SKIP_OR_XFAIL = True
DATES = (int(ck.CKA_START_DATE), int(ck.CKA_END_DATE))
FUNCTIONS = ["C_SetAttributeValue", *CALLS]
#: Takes a date of any length; one that is not in the calendar; none at all; any attribute.
ANY_LENGTH, ANY_TEXT, NONE, ANY_ATTRIBUTE = "any-length", "any-text", "none", "any-attribute"


class Module(KeyMakingStore):
    """It looks at the dates and at the class. ``fault`` names what it does not look at."""

    def _refusal(self, given: Attributes) -> int:
        kind = given.get(int(ck.CKA_CLASS), b"\4")[0]
        foreign = {int(ck.CKA_SIGN)} if kind == ck.CKO_DATA else {int(ck.CKA_MODULUS)}
        if foreign & given.keys() and self.fault != ANY_ATTRIBUTE:
            return int(ck.CKR_TEMPLATE_INCONSISTENT)
        for date in (given[kind] for kind in DATES if kind in given):
            if self.fault == NONE:
                return int(ck.CKR_ATTRIBUTE_TYPE_INVALID)
            if len(date) != 8 and self.fault != ANY_LENGTH:
                return int(ck.CKR_ATTRIBUTE_VALUE_INVALID)
            is_date = date.isdigit() and b"01" <= date[4:6] <= b"12" and b"01" <= date[6:8] <= b"31"
            if not is_date and self.fault != ANY_TEXT and not self._is_taken(date):
                return int(ck.CKR_ATTRIBUTE_VALUE_INVALID)
        return 0

    def _is_taken(self, date: bytes) -> bool:
        return self.fault == ANY_LENGTH and len(date) != 8

    def add(self, attributes: Attributes, out: Any, operation: str) -> int:
        return self._refusal(attributes) or super().add(attributes, out, operation)

    def C_SetAttributeValue(self, session: int, handle: int, template: Any, count: int) -> int:  # noqa: N802
        return self._refusal(parse(template, count)) or super().C_SetAttributeValue(
            session, handle, template, count
        )


def _session(module: Module) -> Any:
    return session(through_the_call_layer(module))


def _told() -> list[str]:
    return [each.summary for each in C.get_records()]


@pytest.mark.parametrize("function", FUNCTIONS)
@pytest.mark.parametrize(
    ("fault", "wanted", "findings"),
    [("", "pass", 0), (ANY_LENGTH, "fail", 3), (ANY_TEXT, "fail", 3), (NONE, "skip", 0)],
)
def test_dates(function: str, fault: str, wanted: str, findings: int) -> None:
    known_state.forget_everything()
    module = Module(fault)
    test = fuzz.TestBadDates().test_bad_date
    assert outcome(lambda: test(_session(module), function)) == wanted
    assert len(_told()) == findings, _told()
    assert all("no CK_DATE" in each for each in _told())
    assert not module.objects


@pytest.mark.parametrize("function", FUNCTIONS)
def test_a_new_date_that_is_refused_for_a_key_gets_a_note(function: str) -> None:
    """It may be refused (4.1.2), but the table of the standard says that it can be changed."""
    compliance.clear_notes()
    test = fuzz.TestBadDates().test_bad_date
    assert outcome(lambda: test(_session(Module(NONE)), function)) == "skip"
    noted = [each.description for each in compliance.get_notes()]
    compliance.clear_notes()
    wanted = ["CKA_START_DATE cannot be changed"] if function == "C_SetAttributeValue" else []
    assert len(noted) == len(wanted) and all(map(str.__contains__, noted, wanted)), noted


@pytest.mark.parametrize(
    ("wanted", "attribute", "value"),
    [(fuzz.DATA_OBJECT, ck.CKA_SIGN, True), (fuzz.AES_KEY, ck.CKA_MODULUS, b"\xc1" * 256)],
)
@pytest.mark.parametrize(("fault", "verdict"), [("", "pass"), (ANY_ATTRIBUTE, "fail")])
def test_attribute_of_another_class(
    wanted: dict[Any, Any], attribute: int, value: Any, fault: str, verdict: str
) -> None:
    known_state.forget_everything()
    module = Module(fault)
    test = fuzz.TestAttributeOfAnotherClass().test_create_object
    assert outcome(lambda: test(_session(module), wanted, attribute, value)) == verdict
    assert not module.objects


@pytest.mark.parametrize("value", [b"2026", b"20261301", b""])
def test_bytes_that_are_no_date_are_sent_as_they_are(value: bytes) -> None:
    assert bytes(attr_auto(DATES[0], value).storage) == value
