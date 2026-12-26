"""Pin what the profile checks can establish: partial observations, not conformance.

The OASIS profile probes are inexpensive checks over a flat function table and
a few objects. This file pins that observed scope so any future extension of
the evidence (object support, published case receipts) is a deliberate change,
not a silent reinterpretation.
"""

from __future__ import annotations

from types import SimpleNamespace
from typing import Any
from unittest.mock import patch

from pkcs11_check import compliance_profiles as profiles
from pkcs11_check.testcases import test_profiles

_FUNCTION_COUNTS = {1: 16, 2: 21, 3: 20, 4: 16, 6: 17}


def test_profile_table_keeps_known_flat_shape() -> None:
    assert set(profiles.PROFILE_TABLE) == set(_FUNCTION_COUNTS)
    assert sorted(profiles.PROFILE_TEST_EXCLUDED) == [5]
    for pid, width in _FUNCTION_COUNTS.items():
        row = profiles.PROFILE_TABLE[pid]
        assert len(set(row.required_functions)) == width
        assert row.required_attributes == {each.attribute for each in profiles.BASELINE_ATTRIBUTES}


def test_authentication_signing_alternative_both_pass() -> None:
    check = test_profiles.TestProfileBehavioralConformance()
    base = set(profiles.PROFILE_TABLE[3].required_functions)
    seen = []
    with patch.object(test_profiles, "_read_profile_ids_detailed", return_value=({1, 3}, False)):
        for label, extra in (
            ("single", {"C_Sign"}),
            ("multi", {"C_SignUpdate", "C_SignFinal"}),
        ):
            names = set(base) | extra
            session = SimpleNamespace(
                raw=SimpleNamespace(available_function_names=lambda: set(names))
            )
            check.test_advertised_profiles_have_required_functions(session)
            seen.append(label)
    assert seen == ["single", "multi"]


def test_certificate_leg_searches_without_reading() -> None:
    check = test_profiles.TestProfileBehavioralConformance()
    with (
        patch.object(test_profiles, "_read_profile_ids_detailed", return_value=({1, 4}, False)),
        patch.object(test_profiles, "find_objects", return_value=[10]) as search,
        patch.object(test_profiles, "read_attributes", return_value={}) as read,
    ):
        check.test_advertised_profiles_have_required_object_classes(
            SimpleNamespace(raw=object(), sh=1)
        )
    assert search.call_count == 1
    assert read.call_count == 0


def test_profile_ids_detail_hook_shape() -> None:
    seen: dict[str, Any] = {}

    def _hook(rs: Any) -> tuple[set[int], bool]:
        seen["rs"] = rs
        return ({2}, False)

    names = set(profiles.PROFILE_TABLE[2].required_functions)
    session = SimpleNamespace(raw=SimpleNamespace(available_function_names=lambda: set(names)))
    with patch.object(test_profiles, "_read_profile_ids_detailed", _hook):
        test_profiles.TestProfileBehavioralConformance().test_advertised_profiles_have_required_functions(
            session
        )
    assert seen["rs"] is session
