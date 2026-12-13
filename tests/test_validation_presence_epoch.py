"""Reinitialization should not carry forward another inventory's evidence."""

from __future__ import annotations

from collections.abc import Iterator
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from pkcs11_check import classification, compliance
from pkcs11_check.core.loader import P11Module
from pkcs11_check.fixtures import RawSession
from pkcs11_check.raw.rv import CkrAssertionError
from pkcs11_check.raw.types_std import (
    CKR_FUNCTION_FAILED,
    CKR_OK,
    CKR_OPERATION_NOT_VALIDATED,
)
from pkcs11_check.testcases import _capability_claims as claims


@pytest.fixture(autouse=True)
def _isolated() -> Iterator[None]:
    claims.reset_validation_object_cache()
    compliance.clear_notes()
    yield
    claims.reset_validation_object_cache()
    compliance.clear_notes()


def _observe(module: P11Module) -> str:
    # One claim per observation, with fresh collectors as at a test boundary.
    classification.clear()
    compliance.clear_notes()
    session = RawSession(raw=module.raw, sh=17, slot_id=3)
    refused = CkrAssertionError(
        "synthetic validation-policy refusal", int(CKR_OPERATION_NOT_VALIDATED)
    )
    assert claims.claim_refusal_passes(refused, session, probe_key="CKM_SHA256:digest")
    notes = compliance.serialize_notes(compliance.get_notes())
    assert len(notes) == 1
    record = classification.get_records()[-1]
    assert (record.reason, record.outcome) == ("sanctioned_refusal", "pass")
    assert record.summary == notes[0]["description"]
    return record.summary


@pytest.mark.parametrize(
    ("before", "after"),
    [
        pytest.param(True, False, id="removed"),
        pytest.param(False, True, id="added"),
        pytest.param(True, True, id="stable-present"),
        pytest.param(False, False, id="stable-empty"),
        pytest.param(None, True, id="initial-unknown"),
    ],
)
def test_presence_follows_successful_reinitialization(
    monkeypatch: pytest.MonkeyPatch, before: bool | None, after: bool
) -> None:
    raw = SimpleNamespace(C_Finalize=lambda _x: CKR_OK, C_Initialize=lambda _x: CKR_OK)
    module = P11Module(Path("synthetic"), raw)

    def find(*_args: Any) -> list[int]:
        present = after if module.reinit_count else before
        if present is None:
            raise CkrAssertionError("unavailable inventory", int(CKR_FUNCTION_FAILED))
        return [73] if present else []

    monkeypatch.setattr(claims, "find_objects", find)
    first = _observe(module)
    assert f"objects present: {before if before is not None else 'unknown'}" in first
    module.reinitialize()
    assert module.reinit_count == 1
    current = _observe(module)
    assert f"objects present: {after}" in current, "stale validation presence after reinit"
