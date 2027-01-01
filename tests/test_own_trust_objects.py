"""Trust objects that the tests make, with modules that treat them wrongly."""

from __future__ import annotations

from typing import Any

import pytest

from pkcs11_check import classification as C  # noqa: N812
from pkcs11_check.raw import known_state
from pkcs11_check.raw import types_std as ck
from pkcs11_check.testcases import test_trust_objects as trust
from tests._scripted_objects import Attributes, ObjectStore, parse, ulong
from tests.test_general_error_for_a_bad_request import _session
from tests.test_unnamed_refusals import outcome

NO_SKIP_OR_XFAIL = True
NO_TRUST, NO_CHANGE, ONE_EACH = "no-trust", "no-change", "one-for-each-certificate"
TAKES_ALL, COPIES_ALL, WANTS_HASH = "takes-all", "copies-all", "always-wants-a-hash"
IGNORES_CHANGE, LOSES_HASH, NOT_FOUND, STAYS = "ignores-change", "loses-hash", "not-found", "stays"
PRIVATE, SHARED_COPY = "private", "shared-copy"
#: It looks for the hash only in C_CreateObject; it has a rule of its own, with the right code.
ONLY_CREATE, OWN_RULE = "only-create", "own-rule"
_TRUSTS_NOTHING = (ulong(ck.CKT_TRUST_UNKNOWN), ulong(ck.CKT_NOT_TRUSTED))
_USAGES = (int(ck.CKA_TRUST_SERVER_AUTH), int(ck.CKA_TRUST_CLIENT_AUTH))
_NEEDED = {int(ck.CKA_ISSUER), int(ck.CKA_SERIAL_NUMBER)}
_HASH = int(ck.CKA_HASH_OF_CERTIFICATE)


class Module(ObjectStore):
    """It keeps trust objects by the rules of the standard, except for ``fault``."""

    def _refusal(self, new: Attributes, operation: str) -> int:
        if self.fault == NO_TRUST:
            return int(ck.CKR_ATTRIBUTE_VALUE_INVALID)
        if self.fault == TAKES_ALL or (
            self.fault in (COPIES_ALL, ONLY_CREATE) and operation == "C_CopyObject"
        ):
            return 0
        trusts = any(new.get(each, _TRUSTS_NOTHING[0]) not in _TRUSTS_NOTHING for each in _USAGES)
        always = self.fault in (WANTS_HASH, OWN_RULE)
        if _NEEDED | ({_HASH} if trusts or always else set()) <= new.keys():
            return 0
        code = (
            ck.CKR_TEMPLATE_INCONSISTENT if self.fault == OWN_RULE else ck.CKR_TEMPLATE_INCOMPLETE
        )
        return int(code)

    def add(self, attributes: Attributes, out: Any, operation: str) -> int:
        if not attributes:
            return int(ck.CKR_TEMPLATE_INCOMPLETE)
        new = {int(ck.CKA_MODIFIABLE): b"\1", int(ck.CKA_PRIVATE): b"\0"} | attributes
        if refused := self._refusal(new, operation):
            return refused
        if self.fault == ONE_EACH and operation == "C_CopyObject":
            return int(ck.CKR_ACTION_PROHIBITED)
        if self.fault == PRIVATE:
            new[int(ck.CKA_PRIVATE)] = b"\1"
        if self.fault == LOSES_HASH:
            new.pop(_HASH, None)
        return super().add(new, out, operation)

    def C_CopyObject(  # noqa: N802
        self, session: int, handle: int, template: Any, count: int, out: Any
    ) -> int:
        rv = super().C_CopyObject(session, handle, template, count, out)
        if self.fault == SHARED_COPY and not rv:
            self.objects[handle] |= parse(template, count)
        return rv

    def C_SetAttributeValue(self, session: int, handle: int, template: Any, count: int) -> int:  # noqa: N802
        if self.fault == NO_CHANGE:
            return int(ck.CKR_ATTRIBUTE_READ_ONLY)
        if self.fault == IGNORES_CHANGE:
            return 0
        if self.fault == COPIES_ALL:
            new = self.objects[handle] | parse(template, count)
            if refused := self._refusal(new, "C_SetAttributeValue"):
                return refused
        return super().C_SetAttributeValue(session, handle, template, count)

    def C_DestroyObject(self, session: int, handle: int) -> int:  # noqa: N802
        return 0 if self.fault == STAYS else super().C_DestroyObject(session, handle)

    def matches(self, wanted: Attributes) -> list[int]:
        return [] if self.fault == NOT_FOUND else super().matches(wanted)


_CREATE, _CHANGE, _COPY = "test_create_find_and_destroy", "test_change", "test_copy"
_WITHOUT, _DISTRUST = "test_create_without", "test_distrust_needs_no_hash"
_RULES = "test_a_copy_follows_the_rules_of_a_new_object"


def _result(fault: str, test: str) -> str:
    known_state.forget_everything()
    module = Module(fault)
    arguments = [(ck.CKA_ISSUER,)] if test == _WITHOUT else []
    check = getattr(trust.TestOwnTrustObjects(), test)
    result = outcome(lambda: check(_session(module), *arguments))
    assert fault == STAYS or not module.objects
    return result


@pytest.mark.parametrize("test", [_CREATE, _CHANGE, _COPY, _WITHOUT, _DISTRUST, _RULES])
@pytest.mark.parametrize(("fault", "wanted"), [("", "pass"), (NO_TRUST, "skip")])
def test_a_good_module_and_one_without_trust_objects(test: str, fault: str, wanted: str) -> None:
    assert _result(fault, test) == wanted
    assert not C.get_records()


@pytest.mark.parametrize(
    ("fault", "test", "wanted", "words"),
    [
        (LOSES_HASH, _CREATE, "fail", "CKA_HASH_OF_CERTIFICATE cannot be read"),
        (PRIVATE, _CREATE, "fail", "CKA_PRIVATE has another value"),
        (NOT_FOUND, _CREATE, "fail", "not found"),
        (STAYS, _CREATE, "fail", "still found"),
        (IGNORES_CHANGE, _CHANGE, "fail", "CKA_TRUST_SERVER_AUTH has another value"),
        (SHARED_COPY, _COPY, "fail", "after its copy"),
        (TAKES_ALL, _WITHOUT, "fail", "without CKA_ISSUER: accepted"),
        (WANTS_HASH, _DISTRUST, "xfail", "nothing is missing"),
        (COPIES_ALL, _RULES, "fail", "trust anchor without CKA_HASH_OF_CERTIFICATE"),
    ],
)
def test_a_faulty_module(fault: str, test: str, wanted: str, words: str) -> None:
    assert _result(fault, test) == wanted
    assert words in " ".join(each.summary for each in C.get_records())


@pytest.mark.parametrize(
    ("fault", "test", "wanted"),
    [
        (NO_CHANGE, _CHANGE, "skip"),
        (ONE_EACH, _COPY, "skip"),
        (ONE_EACH, _RULES, "pass"),
        (ONLY_CREATE, _RULES, "pass"),
        (OWN_RULE, _DISTRUST, "pass"),
        (TAKES_ALL, _RULES, "skip"),  # the same is found without a copy
        (WANTS_HASH, _RULES, "skip"),
    ],
)
def test_what_a_module_may_refuse(fault: str, test: str, wanted: str) -> None:
    assert _result(fault, test) == wanted
    assert not C.get_records()
