"""A search that ignores an attribute, or misses an object, fails the search tests."""

from __future__ import annotations

from collections.abc import Callable, Iterator
from typing import Any

import pytest

from pkcs11_check import classification as C  # noqa: N812
from pkcs11_check import compliance
from pkcs11_check.raw.types_std import (
    CK_UNAVAILABLE_INFORMATION,
    CKA_APPLICATION,
    CKA_CLASS,
    CKA_ID,
    CKA_ISSUER,
    CKA_KEY_TYPE,
    CKA_LABEL,
    CKA_SERIAL_NUMBER,
    CKA_SUBJECT,
    CKO_PRIVATE_KEY,
    CKO_PUBLIC_KEY,
    CKO_SECRET_KEY,
    CKR_ATTRIBUTE_TYPE_INVALID,
    CKR_ATTRIBUTE_VALUE_INVALID,
    CKR_DEVICE_ERROR,
    CKR_DEVICE_MEMORY,
    CKR_OK,
    CKR_TOKEN_RESOURCE_EXCEEDED,
)
from pkcs11_check.testcases import test_data_objects as data
from pkcs11_check.testcases import test_object_search_patterns as patterns
from pkcs11_check.testcases.x509 import conftest as certificates
from pkcs11_check.testcases.x509 import test_search as certificate_search
from tests._scripted_objects import Attributes, ObjectStore, parse, session, ulong


class _Module(ObjectStore):
    """``ignored`` is not compared, ``unfound`` never matches, ``untold`` cannot be read."""

    def __init__(self, **faults: Any) -> None:
        super().__init__()
        self.ignored = faults.get("ignored")
        self.unfound = faults.get("unfound")
        self.untold = faults.get("untold")
        self.changed = faults.get("changed")
        self.longest = faults.get("longest", 1 << 20)
        self.too_long = faults.get("too_long", CKR_OK)
        self.stops_at_zero = faults.get("stops_at_zero")
        self.keeps_to_zero = faults.get("keeps_to_zero")
        self.room = faults.get("room", 99)
        self.room_code = faults.get("room_code", CKR_DEVICE_MEMORY)

    def add(self, attributes: Attributes, out: Any, operation: str) -> int:
        if len(self.objects) >= self.room:
            return int(self.room_code)
        if operation == "C_GenerateKey":
            attributes = {int(CKA_CLASS): ulong(CKO_SECRET_KEY)} | attributes
        if self.keeps_to_zero in attributes:
            attributes[self.keeps_to_zero] = attributes[self.keeps_to_zero].split(b"\0")[0]
        if self.changed in attributes:
            attributes[self.changed] = b"something else"
        return super().add(attributes, out, operation)

    def C_GenerateKeyPair(self, _sh: int, _mech: Any, *rest: Any) -> int:  # noqa: N802
        public, n_public, private, n_private, out_public, out_private = rest
        for cls, template, count, out in (
            (CKO_PUBLIC_KEY, public, n_public, out_public),
            (CKO_PRIVATE_KEY, private, n_private, out_private),
        ):
            attributes = {int(CKA_CLASS): ulong(cls)} | parse(template, count)
            self.add(attributes, out, "C_GenerateKeyPair")
        return int(CKR_OK)

    def matches(self, wanted: Attributes) -> list[int]:
        if self.unfound in wanted:
            return []
        ignored = {self.ignored} | {k for k, v in wanted.items() if len(v) > self.longest}
        wanted = {k: v for k, v in wanted.items() if k not in ignored}
        if (cut := self.stops_at_zero) not in wanted:
            return super().matches(wanted)
        start = wanted.pop(cut).split(b"\0")[0]
        found = super().matches(wanted)
        return [h for h in found if self.objects[h].get(cut, b"").split(b"\0")[0] == start]

    def C_FindObjectsInit(self, session: int, template: Any, count: int) -> int:  # noqa: N802
        if any(template[i].ulValueLen > self.longest for i in range(count)) and self.too_long:
            return int(self.too_long)
        return super().C_FindObjectsInit(session, template, count)

    def C_GetAttributeValue(  # noqa: N802
        self, session: int, handle: int, template: Any, count: int
    ) -> int:
        if any(template[i].type == self.untold for i in range(count)):
            template[0].ulValueLen = CK_UNAVAILABLE_INFORMATION
            return int(CKR_ATTRIBUTE_TYPE_INVALID)
        return super().C_GetAttributeValue(session, handle, template, count)


def _certificate(rs: Any) -> None:
    pem = "\n".join(("-----BEGIN-----", _certificate_text(), "-----END-----"))
    certificate_search.TestCertificateSearchExtended().test_search_by_attributes_extracted(
        {"id": "case", "peer_certificate": pem}, rs, None, "3.2"
    )


def _certificate_text() -> str:
    import base64

    return base64.b64encode(certificates._san_only_cert_der()).decode()


def _unusual(test: Callable[..., None], attribute: int) -> Callable[[Any], None]:
    return lambda rs: test(rs, attribute)


_by_id = patterns.TestSearchByID()
_values = patterns.TestSearchByUnusualValues()
_TESTS: dict[str, Callable[[Any], None]] = {
    "id": _by_id.test_find_key_by_id,
    "start of an id": _by_id.test_no_match_by_wrong_id,
    "id and class": _by_id.test_search_by_id_and_class,
    "long id": _unusual(_values.test_a_value_longer_than_any_finds_nothing, CKA_ID),
    "long label": _unusual(_values.test_a_value_longer_than_any_finds_nothing, CKA_LABEL),
    "zero in an id": _unusual(_values.test_what_follows_a_zero_byte_counts, CKA_ID),
    "zero in a label": _unusual(_values.test_what_follows_a_zero_byte_counts, CKA_LABEL),
    "class": patterns.TestKeypairIDLinkage().test_find_keypair_by_id,
    "key type": patterns.TestMultiAttributeSearch().test_search_filters_correctly,
    "application": data.TestDataObjectSearch().test_search_by_application,
    "certificate": _certificate,
}


@pytest.fixture(autouse=True)
def _clean() -> Iterator[None]:
    for forget in (C.clear, compliance.clear_notes, certificates._CERT_STORAGE_SUPPORTED.clear):
        forget()
    yield
    for forget in (C.clear, compliance.clear_notes, certificates._CERT_STORAGE_SUPPORTED.clear):
        forget()


def _run(test: str, **faults: Any) -> list[str]:
    module = _Module(**{k: int(v) for k, v in faults.items()})
    try:
        _TESTS[test](session(module))
    finally:
        assert not module.objects
    return [record.reason for record in C.get_records()]


@pytest.mark.parametrize("test", _TESTS)
def test_a_correct_module_passes(test: str) -> None:
    assert _run(test) == []
    assert compliance.get_notes() == []


_SEARCHED = [
    ("id", CKA_ID),
    ("id and class", CKA_ID),
    ("class", CKA_CLASS),
    ("application", CKA_APPLICATION),
    ("certificate", CKA_ISSUER),
    ("certificate", CKA_SERIAL_NUMBER),
]


@pytest.mark.parametrize(
    ("test", "attribute", "room"),
    # A key pair needs room for two.
    [(*each, room) for each in _SEARCHED for room in (99, 1) if (each[0], room) != ("class", 1)],
)
def test_an_ignored_attribute_is_a_wrong_result(test: str, attribute: int, room: int) -> None:
    with pytest.raises(pytest.fail.Exception, match="returned an object with another"):
        _run(test, ignored=attribute, room=room)
    # A search has no mechanism, not even that of the key generation before it.
    assert [(each.reason, each.mechanism) for each in C.get_records()] == [("wrong_result", None)]


@pytest.mark.parametrize("attribute", [CKA_CLASS, CKA_KEY_TYPE])
def test_the_type_of_a_key_is_compared(attribute: int) -> None:
    with pytest.raises(pytest.fail.Exception, match="returned an object with another"):
        _run("key type", ignored=attribute)


def test_an_id_that_only_starts_like_the_searched_one_is_no_match() -> None:
    with pytest.raises(AssertionError):
        _run("start of an id", ignored=CKA_ID)


@pytest.mark.parametrize(("test", "attribute"), _SEARCHED)
def test_an_object_that_is_not_found_by_its_own_value_is_a_wrong_result(
    test: str, attribute: int
) -> None:
    with pytest.raises(pytest.fail.Exception, match="did not return the object that has this"):
        _run(test, unfound=attribute)
    assert [(each.reason, each.mechanism) for each in C.get_records()] == [("wrong_result", None)]


def test_a_value_that_the_module_does_not_tell_is_not_a_wrong_result() -> None:
    with pytest.raises(pytest.xfail.Exception, match="does not tell its CKA_ID"):
        _run("id", unfound=CKA_ID, untold=CKA_ID)


def test_a_value_that_the_module_changed_is_blamed_on_the_value() -> None:
    with pytest.raises(pytest.fail.Exception, match="its CKA_ID is another one"):
        _run("id", changed=CKA_ID)
    (record,) = C.get_records()
    assert (record.reason, record.operation) == ("wrong_result", "C_GetAttributeValue")


@pytest.mark.parametrize("test", ["id", "id and class", "application", "certificate"])
@pytest.mark.parametrize("code", [CKR_DEVICE_MEMORY, CKR_TOKEN_RESOURCE_EXCEEDED])
def test_a_token_with_room_for_one_object_is_not_blamed(test: str, code: int) -> None:
    assert _run(test, room=1, room_code=code) == []
    (only,) = compliance.get_notes()
    assert "room for 1 of 2 objects" in only.description


def test_another_refusal_of_the_second_object_is_not_hidden() -> None:
    with pytest.raises(BaseException, match="CKR_DEVICE_ERROR"):
        _run("application", room=1, room_code=CKR_DEVICE_ERROR)


def test_a_certificate_attribute_that_the_module_does_not_tell_is_not_searched() -> None:
    assert _run("certificate", untold=CKA_SUBJECT) == ["honest_deviation"]


_UNUSUAL = pytest.mark.parametrize(("name", "attribute"), [("id", CKA_ID), ("label", CKA_LABEL)])


@_UNUSUAL
@pytest.mark.parametrize("longest", [64, 255, 1024])
def test_a_value_that_is_dropped_because_it_is_too_long(
    name: str, attribute: int, longest: int
) -> None:
    """The search without it gives every object, and an application takes a wrong key."""
    with pytest.raises(pytest.fail.Exception, match="returned an object with another"):
        _run(f"long {name}", longest=longest)
    assert [(each.reason, each.mechanism) for each in C.get_records()] == [("wrong_result", None)]


@_UNUSUAL
def test_a_module_can_refuse_a_value_that_no_object_has(name: str, attribute: int) -> None:
    assert _run(f"long {name}", longest=64, too_long=CKR_ATTRIBUTE_VALUE_INVALID) == []


@_UNUSUAL
def test_another_error_for_a_long_value_is_not_hidden(name: str, attribute: int) -> None:
    with pytest.raises(BaseException, match="CKR_DEVICE_ERROR"):
        _run(f"long {name}", longest=64, too_long=CKR_DEVICE_ERROR)


@_UNUSUAL
@pytest.mark.parametrize("room", [99, 1])
def test_a_comparison_that_stops_at_a_zero_byte(name: str, attribute: int, room: int) -> None:
    article = "an" if name == "id" else "a"
    with pytest.raises(pytest.fail.Exception, match="returned an object with another"):
        _run(f"zero in {article} {name}", stops_at_zero=attribute, room=room)


@_UNUSUAL
def test_a_value_that_is_kept_only_up_to_a_zero_byte(name: str, attribute: int) -> None:
    article = "an" if name == "id" else "a"
    with pytest.raises(pytest.fail.Exception, match="is another one|with another"):
        _run(f"zero in {article} {name}", keeps_to_zero=attribute)
