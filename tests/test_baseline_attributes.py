"""The attributes of the Baseline Provider profile, each with a result of its own."""

from __future__ import annotations

from typing import Any

import pytest

from pkcs11_check import classification
from pkcs11_check.compliance_profiles import BASELINE_ATTRIBUTES, PROFILE_TABLE
from pkcs11_check.raw.types_std import (
    CK_UNAVAILABLE_INFORMATION,
    CKA_CLASS,
    CKA_ID,
    CKA_LABEL,
    CKA_MODIFIABLE,
    CKA_PRIVATE,
    CKA_PROFILE_ID,
    CKA_TOKEN,
    CKA_UNIQUE_ID,
    CKA_VALUE,
    CKO_CERTIFICATE,
    CKO_DATA,
    CKO_PROFILE,
    CKP_BASELINE_PROVIDER,
    CKP_COMPLETE_PROVIDER,
    CKP_VENDOR_DEFINED,
    CKR_ATTRIBUTE_TYPE_INVALID,
    CKR_OK,
    CKR_TEMPLATE_INCONSISTENT,
)
from pkcs11_check.testcases import _profile_evidence as evidence
from pkcs11_check.testcases import test_profiles
from pkcs11_check.testcases._own_objects import new_label
from pkcs11_check.testcases._profile_evidence import Support
from tests._scripted_objects import Attributes, ObjectStore, session, through_the_call_layer, ulong

_CONTEXTS = {each.attribute: each for each in BASELINE_ATTRIBUTES}


def test_the_mapping_has_the_nine_attributes_and_asks_a_profile_object_for_three() -> None:
    assert set(_CONTEXTS) == {
        CKA_CLASS,
        CKA_TOKEN,
        CKA_VALUE,
        CKA_ID,
        CKA_PRIVATE,
        CKA_MODIFIABLE,
        CKA_LABEL,
        CKA_UNIQUE_ID,
        CKA_PROFILE_ID,
    }
    assert len(BASELINE_ATTRIBUTES) == 9
    assert all(each.precondition and each.source for each in BASELINE_ATTRIBUTES)
    of_profile = evidence.applicable(BASELINE_ATTRIBUTES, CKO_PROFILE)
    assert set(of_profile) == {CKA_CLASS, CKA_UNIQUE_ID, CKA_PROFILE_ID}
    of_data = evidence.applicable(BASELINE_ATTRIBUTES, CKO_DATA)
    assert set(_CONTEXTS) - set(of_data) == {CKA_ID, CKA_PROFILE_ID}


class _Module(ObjectStore):
    """A correct module with one profile object, unless a test changes it."""

    profile = int(CKP_BASELINE_PROVIDER)
    refuses = False
    without: tuple[int, ...] = ()
    changed: Attributes = {}
    undelivered: tuple[int, ...] = ()

    def __init__(self) -> None:
        super().__init__()
        self.objects[1] = {
            int(CKA_CLASS): ulong(CKO_PROFILE),
            int(CKA_PROFILE_ID): ulong(self.profile),
        }
        self.asked: set[int] = set()

    def add(self, attributes: Attributes, out: Any, operation: str) -> int:
        if self.refuses:
            return int(CKR_TEMPLATE_INCONSISTENT)
        full = {int(CKA_PRIVATE): b"\0", int(CKA_MODIFIABLE): b"\1", int(CKA_UNIQUE_ID): b"id-7"}
        full |= attributes | self.changed
        kept = {k: v for k, v in full.items() if k not in self.without}
        return super().add(kept, out, operation)

    def C_GetAttributeValue(self, session: int, handle: int, wanted: Any, n: int) -> int:  # noqa: N802
        if handle != 1:
            self.asked |= {int(wanted[i].type) for i in range(n)}
        rv = super().C_GetAttributeValue(session, handle, wanted, n)
        for i in range(n):
            if handle != 1 and int(wanted[i].type) in self.undelivered:
                wanted[i].ulValueLen = CK_UNAVAILABLE_INFORMATION
        return rv


def _run(
    monkeypatch: pytest.MonkeyPatch, **settings: Any
) -> tuple[_Module, dict[str, dict[str, Any]], list[classification.Classification]]:
    module = type("_Changed", (_Module,), settings)()
    told: list[tuple[str, Any]] = []
    monkeypatch.setattr(test_profiles, "_property_recorder", [lambda *each: told.append(each)])
    classification.clear()
    try:
        test_profiles.TestBaselineAttributes().test_attributes_of_a_data_object(
            session(through_the_call_layer(module))
        )
    finally:
        records = classification.get_records()
        classification.clear()
        module.told = told
    ((name, facts),) = told
    assert name == "pkcs11_baseline_attributes_v1"
    assert "not the whole profile" in facts["scope"]
    return module, {each["attribute"]: each for each in facts["attributes"]}, records


def test_a_correct_module_has_no_finding_and_no_object_stays(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    module, shown, records = _run(monkeypatch)
    assert not records
    assert set(module.objects) == {1}
    assert module.asked == set(evidence.applicable(BASELINE_ATTRIBUTES, CKO_DATA))
    results = {name: each["result"] for name, each in shown.items()}
    assert results.pop("CKA_ID") == results.pop("CKA_PROFILE_ID") == "not_applicable"
    assert set(results.values()) == {"delivered"}
    # The value is a label, too.
    value = shown["CKA_VALUE"]
    assert (value["rv"], value["length"]) == (int(CKR_OK), len(new_label()))


@pytest.mark.parametrize(
    ("settings", "attribute", "result", "reason"),
    [
        ({"without": (CKA_UNIQUE_ID,)}, "CKA_UNIQUE_ID", "not_supported", "honest_deviation"),
        ({"undelivered": (CKA_LABEL,)}, "CKA_LABEL", "not_delivered", "honest_deviation"),
        ({"changed": {CKA_UNIQUE_ID: b""}}, "CKA_UNIQUE_ID", "other_value", "honest_deviation"),
        ({"changed": {CKA_MODIFIABLE: b"\0"}}, "CKA_MODIFIABLE", "other_value", "honest_deviation"),
        ({"changed": {CKA_TOKEN: b"\1"}}, "CKA_TOKEN", "other_value", "self_contradiction"),
        ({"changed": {CKA_VALUE: b""}}, "CKA_VALUE", "other_value", "self_contradiction"),
    ],
)
def test_one_fault_among_right_answers(
    monkeypatch: pytest.MonkeyPatch,
    settings: dict[str, Any],
    attribute: str,
    result: str,
    reason: str,
) -> None:
    _, shown, records = _run(monkeypatch, **settings)
    assert shown[attribute]["result"] == result
    assert [(each.reason, attribute in each.label) for each in records] == [(reason, True)]
    others = {e["result"] for name, e in shown.items() if name != attribute}
    assert others == {"delivered", "not_applicable"}


def _others(module: _Module) -> dict[str, dict[str, Any]]:
    ((_, facts),) = module.told
    return {each["attribute"]: each for each in facts["other_requirements"]}


def test_the_other_requirements_are_shown_with_the_objects_that_they_need(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    others = _others(_run(monkeypatch)[0])
    assert set(others) == {"CKA_ID", "CKA_PROFILE_ID"}
    assert others["CKA_ID"]["status"] == "no usable context"
    assert {"CKO_CERTIFICATE", "CKO_PRIVATE_KEY"} <= set(others["CKA_ID"]["objects"])
    assert "CKO_DATA" not in others["CKA_ID"]["objects"]
    assert others["CKA_ID"]["precondition"] == _CONTEXTS[int(CKA_ID)].precondition
    # The test read it to know which profiles there are.
    assert others["CKA_PROFILE_ID"]["status"] == "read from a profile object"


def test_a_fault_of_the_data_object_is_no_missing_context(monkeypatch: pytest.MonkeyPatch) -> None:
    """The code of the common call is about CKA_UNIQUE_ID, and must not be told for the label."""
    module, shown, _ = _run(monkeypatch, without=(CKA_UNIQUE_ID,), undelivered=(CKA_LABEL,))
    invalid = int(CKR_ATTRIBUTE_TYPE_INVALID)
    result = {name: (each["result"], each["rv"]) for name, each in shown.items()}
    assert result["CKA_UNIQUE_ID"] == ("not_supported", invalid)
    assert result["CKA_LABEL"] == ("not_delivered", int(CKR_OK))
    assert set(_others(module)) == {"CKA_ID", "CKA_PROFILE_ID"}


def test_values_that_come_only_alone_are_on_record(monkeypatch: pytest.MonkeyPatch) -> None:
    class Alone(_Module):
        def C_GetAttributeValue(self, session: int, handle: int, wanted: Any, n: int) -> int:  # noqa: N802
            rv = _Module.C_GetAttributeValue(self, session, handle, wanted, n)
            if n == 1:
                return rv
            for i in range(n):
                if wanted[i].type in (CKA_LABEL, CKA_VALUE):
                    wanted[i].ulValueLen = CK_UNAVAILABLE_INFORMATION
                    rv = int(CKR_ATTRIBUTE_TYPE_INVALID)
            return rv

    _, shown, records = _run(monkeypatch, C_GetAttributeValue=Alone.C_GetAttributeValue)
    for name in ("CKA_LABEL", "CKA_VALUE"):
        assert shown[name]["result"] == "not_delivered"
        assert shown[name]["rv"] == int(CKR_ATTRIBUTE_TYPE_INVALID)
    assert [each.reason for each in records] == ["honest_deviation"] * 2
    assert "only if it is asked for alone" in str(records[0].summary)


def test_every_attribute_that_a_profile_requires_has_a_context() -> None:
    """A new entry in the profile table needs a line in the mapping, or nobody would see it."""
    for profile in PROFILE_TABLE.values():
        assert profile.required_attributes
        assert profile.required_attributes <= set(_CONTEXTS)
    with pytest.raises(KeyError):
        evidence.other_requirements({0x12345}, [], BASELINE_ATTRIBUTES)


def test_a_private_object_is_right(monkeypatch: pytest.MonkeyPatch) -> None:
    assert not _run(monkeypatch, changed={int(CKA_PRIVATE): b"\1"})[2]


def test_without_a_data_object_nothing_is_known(monkeypatch: pytest.MonkeyPatch) -> None:
    told: list[tuple[str, Any]] = []
    monkeypatch.setattr(test_profiles, "_property_recorder", [lambda *each: told.append(each)])
    module = type("_Changed", (_Module,), {"refuses": True})()
    with pytest.raises(pytest.skip.Exception, match="not known"):
        test_profiles.TestBaselineAttributes().test_attributes_of_a_data_object(
            session(through_the_call_layer(module))
        )
    assert {each["result"] for each in told[0][1]["attributes"]} == {"no_object"}
    status = {e["attribute"]: e["status"] for e in told[0][1]["other_requirements"]}
    assert len(status) == 9 and status.pop("CKA_PROFILE_ID") == "read from a profile object"
    assert set(status.values()) == {"no usable context"}


def test_a_module_without_a_profile_object_is_not_asked(monkeypatch: pytest.MonkeyPatch) -> None:
    module = _Module()
    module.objects.clear()
    with pytest.raises(pytest.skip.Exception, match="No CKO_PROFILE objects"):
        test_profiles.TestBaselineAttributes().test_attributes_of_a_data_object(
            session(through_the_call_layer(module))
        )
    assert not module.objects and not module.asked


@pytest.mark.parametrize(
    ("answer", "support", "rv", "length"),
    [
        ({"without": ()}, Support.EMPTY, CKR_OK, 0),
        ({"without": (CKA_ID,)}, Support.NOT_SUPPORTED, CKR_ATTRIBUTE_TYPE_INVALID, None),
        ({"undelivered": (CKA_ID,)}, Support.NOT_DELIVERED, CKR_OK, None),
    ],
)
def test_an_empty_id_is_a_value_and_nothing_else_is(
    answer: dict[str, Any], support: Support, rv: int, length: int | None
) -> None:
    module = type("_Changed", (_Module,), answer)()
    module.objects[2] = {} if CKA_ID in module.without else {int(CKA_ID): b""}
    (shown,) = evidence.examine(
        through_the_call_layer(module),
        1,
        2,
        [_CONTEXTS[int(CKA_ID)]],
        int(CKO_CERTIFICATE),
        {int(CKA_ID): evidence.ByDefault(b"")},
        what="a certificate",
    )
    records = classification.get_records()
    classification.clear()
    assert (shown.support, shown.rv, shown.length) == (support, int(rv), length)
    assert bool(records) == (support is not Support.EMPTY)


def test_the_complete_provider_has_the_nine_attributes_too(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    module, _, records = _run(monkeypatch, profile=int(CKP_COMPLETE_PROVIDER))
    assert module.asked and not records


def test_a_profile_of_a_vendor_is_not_known() -> None:
    module = type("_Changed", (_Module,), {"profile": int(CKP_VENDOR_DEFINED) + 1})()
    with pytest.raises(pytest.skip.Exception, match="only profiles that the standard does not"):
        test_profiles.TestBaselineAttributes().test_attributes_of_a_data_object(
            session(through_the_call_layer(module))
        )
    assert not module.asked
