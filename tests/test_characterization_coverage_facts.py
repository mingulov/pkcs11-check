"""Run-level native lists are separate witnesses; none grants a case result."""

import pytest

from pkcs11_check.core.characterization.codec import ProfileError
from pkcs11_check.core.characterization.coverage_facts import membership, project_mechanism_lists


def test_native_list_presence_and_name_gaps_do_not_transfer() -> None:
    data = {
        "coverage": {
            "mechanism_coverage": {
                "advertised_names": ["CKM_SHA256", "vendor spelling"],
                "invoked_names": [],
                "accepted_names": ["CKM_SHA256"],
            }
        }
    }
    signals, omitted = project_mechanism_lists(data["coverage"])
    assert signals == {"CKM_SHA256": ["advertised", "accepted"]}
    assert omitted == {"advertised": 1, "invoked": 0, "accepted": 0}
    assert membership(signals, omitted, "CKM_SHA256", "advertised") == "listed"
    assert membership(signals, omitted, "CKM_SHA256", "attempted") == "not reported"
    assert membership(signals, omitted, "CKM_SHA256", "invoked") == "not listed"
    assert membership(signals, omitted, "CKM_SHA3_256", "advertised") == "not listed"


def test_invalid_list_not_reported_as_empty() -> None:
    assert project_mechanism_lists({}) == ({}, {})
    with pytest.raises(ProfileError):
        project_mechanism_lists({"mechanism_coverage": {"invoked_names": ["same", "same"]}})
