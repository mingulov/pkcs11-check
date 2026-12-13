"""Public metadata only. Inspect the consumer of an already-labelled observation."""

from __future__ import annotations

from types import SimpleNamespace
from typing import Any

import pytest

from pkcs11_check import classification
from pkcs11_check.raw import types_std as ck
from pkcs11_check.raw.recipes import AttrReadResult
from pkcs11_check.testcases import test_profiles as profiles
from pkcs11_check.testcases import test_validation_objects as validations

_PROFILE = {
    "readable": "test_profile_objects_have_profile_id",
    "recognized": "test_known_profile_ids",
    "baseline": "test_baseline_or_extended_profile_present",
}
_VALIDATION = {
    "type": ("test_validation_type_is_known", ck.CKA_VALIDATION_TYPE, 0),
    "authority": ("test_validation_authority_type_is_known", ck.CKA_VALIDATION_AUTHORITY_TYPE, 0),
    "level": ("test_validation_level_is_readable", ck.CKA_VALIDATION_LEVEL, 0),
    "module": ("test_validation_module_id_is_string", ck.CKA_VALIDATION_MODULE_ID, "example"),
}
_FIELDS = [*_PROFILE, "inventory", *_VALIDATION]
_STATES = ["known", "marked", "absent", "unavailable"]


def _observation(attr: int, value: Any, state: str) -> AttrReadResult:
    obs = AttrReadResult()
    if state in {"known", "marked"}:
        obs[attr] = value
    if state == "marked":
        obs.unproved_delivery.add(attr)
    elif state == "unavailable":
        obs.unavailable_without_ckr.add(attr)
    return obs


def _read_pair(mp: pytest.MonkeyPatch, field: str, state: str) -> Any:
    # First item has the state under test. Second always has an ordinary value.
    if field in _VALIDATION:
        name, attr, first = _VALIDATION[field]
        last = first
        module = validations
        fn = getattr(validations.TestValidationObjects(), name)
    else:
        attr = ck.CKA_PROFILE_ID
        first, last = 1, 2
        module = profiles
        fn = (
            profiles._read_profile_ids_detailed
            if field == "inventory"
            else getattr(profiles.TestProfileObjects(), _PROFILE[field])
        )
    observations = {11: _observation(attr, first, state), 12: _observation(attr, last, "known")}
    seen: list[int] = []

    def read(raw: Any, sh: int, handle: int, attrs: list[int]) -> AttrReadResult:
        assert attrs == [attr]
        seen.append(handle)
        return observations[handle]

    # The inventory is already complete and has no pagination behavior here.
    for symbol in ("find_objects", "find_all", "find_objects_exhaustive"):
        if hasattr(module, symbol):
            mp.setattr(module, symbol, lambda *_: [11, 12])
    mp.setattr(module, "read_attributes", read)
    result = fn(SimpleNamespace(raw=object(), sh=7))
    assert sorted(seen) == [11, 12]
    return result


@pytest.mark.parametrize("field", _FIELDS)
@pytest.mark.parametrize("state", _STATES)
def test_preserve_public_metadata_state(
    monkeypatch: pytest.MonkeyPatch, field: str, state: str
) -> None:
    classification.clear()
    try:
        result = _read_pair(monkeypatch, field, state)
        observations = list(classification.get_records())
    finally:
        classification.clear()
    if state == "known":
        assert not observations
    else:
        assert len(observations) == 1, "public metadata uncertainty went unreported"
        item = observations[0]
        assert item.operation == "C_GetAttributeValue"
        assert not item.mechanism and not item.actual_ckr
        assert item.outcome == "xfail"
        assert item.reason == ("honest_deviation" if field in _VALIDATION else "not_operational")
        assert bool(item.detail.get("unproved_delivery")) == (state == "marked")
    if field == "inventory":
        assert result == (({1, 2}, False) if state == "known" else ({2}, True))
