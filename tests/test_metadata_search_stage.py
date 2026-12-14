"""A public-object search failure names the step that returned the status.

An inventory that fails to start, advance, or finish reports the same status
either way, but cleanup differs per step -- and on an advance error the last
successful call may be cleanup, not the failed step. The record must carry the
failing C_FindObjects* stage from the recipe, not a guess from the call log.
"""

from __future__ import annotations

from types import SimpleNamespace
from typing import Any

import pytest

from pkcs11_check import classification
from pkcs11_check.raw.types_std import CKR_FUNCTION_FAILED, CKR_OK
from pkcs11_check.testcases.test_profiles import (
    TestProfileBehavioralConformance as _Conformance,
)
from pkcs11_check.testcases.test_profiles import TestProfileObjects as _Profiles

_STAGES = ("C_FindObjectsInit", "C_FindObjects", "C_FindObjectsFinal")


def _staged_session(failing_stage: str) -> Any:
    """A session whose search fails exactly at ``failing_stage`` (or nowhere)."""

    def result(name: str) -> Any:
        return lambda *_args: CKR_FUNCTION_FAILED if name == failing_stage else CKR_OK

    return SimpleNamespace(raw=SimpleNamespace(**{name: result(name) for name in _STAGES}), sh=7)


_BODIES = {
    "profiles": _Profiles().test_profile_object_enumeration,
    "required-functions": (_Conformance().test_advertised_profiles_have_required_functions),
}


@pytest.mark.parametrize("role", ["profiles", "required-functions"])
@pytest.mark.parametrize("stage", _STAGES)
def test_search_failure_carries_its_stage(role: str, stage: str) -> None:
    classification.clear()
    try:
        with pytest.raises(pytest.xfail.Exception):
            _BODIES[role](_staged_session(stage))
        (finding,) = classification.get_records()
        assert finding.outcome == "xfail"
        assert finding.actual_ckr == "CKR_FUNCTION_FAILED"
        assert finding.kind == "metadata"
        assert finding.mechanism is None
        assert finding.operation == stage
    finally:
        classification.clear()


@pytest.mark.parametrize("role", ["profiles", "required-functions"])
def test_empty_inventory_carries_no_finding(role: str) -> None:
    classification.clear()
    try:
        if role == "required-functions":
            with pytest.raises(pytest.skip.Exception):
                _BODIES[role](_staged_session("empty"))
        else:
            _BODIES[role](_staged_session("empty"))
        assert not classification.get_records()
    finally:
        classification.clear()
