"""S72: a refused C_GetMechanismInfo must stay visible, never measured.

Preflight records ``{"error": ...}`` for a mechanism whose info call
raised. The catalog used to drop that error and default flags/min/max
to 0, so downstream consumers read a refusal as a measured zero:
flag fixtures silently excluded the mechanism, the flags test
reported a fabricated ``module reported=0x00000000`` deviation, and
the bounds test passed on 0/0 alone.
"""

from __future__ import annotations

from types import SimpleNamespace

import pytest

from pkcs11_check.classification import clear, get_records
from pkcs11_check.testcases import test_mech_flags as _mech_flags_mod
from pkcs11_check.testcases.mechanism_catalog import MechanismCatalog, MechEntry
from tests._skip_assert import assert_xfails

pytestmark = pytest.mark.timeout(60)


def _catalog(info: dict) -> MechanismCatalog:
    return MechanismCatalog.from_manifest(SimpleNamespace(mechanism_info=info))


def _entry(info: dict) -> MechEntry:
    cat = _catalog({"CKM_AES_CBC": info})
    (entry,) = cat._entries.values()
    return entry


def test_error_only_entry_records_info_error() -> None:
    entry = _entry({"error": "RuntimeError: CKR_FUNCTION_FAILED"})
    assert entry.info_error == "RuntimeError: CKR_FUNCTION_FAILED"
    assert entry.flags == 0


def test_measured_zeros_preserved_without_info_error() -> None:
    entry = _entry({"flags": 0, "min_key_size": 0, "max_key_size": 0})
    assert entry.info_error is None
    assert entry.flags == 0


def test_measured_values_win_over_stray_error_key() -> None:
    entry = _entry({"flags": 0x103, "min_key_size": 16, "max_key_size": 32, "error": "stale"})
    assert entry.info_error is None
    assert entry.flags == 0x103


def test_flags_test_records_not_operational_on_refusal() -> None:
    entry = _entry({"error": "RuntimeError: CKR_FUNCTION_FAILED"})
    clear()
    assert_xfails(
        _mech_flags_mod.TestMechFlags().test_expected_flags_present,
        None,
        entry,  # type: ignore[arg-type]
    )
    records = get_records()
    assert [r.reason for r in records] == ["not_operational"]
    assert "CKR_FUNCTION_FAILED" in records[0].summary


def test_bounds_test_does_not_pass_silently_on_refusal() -> None:
    entry = _entry({"error": "RuntimeError: CKR_FUNCTION_FAILED"})
    clear()
    assert_xfails(
        _mech_flags_mod.TestMechFlags().test_min_le_max_key_size,
        None,
        entry,  # type: ignore[arg-type]
    )
    records = get_records()
    assert [r.reason for r in records] == ["not_operational"]


def test_bounds_test_still_passes_on_measured_zero_zero() -> None:
    entry = _entry({"flags": 0, "min_key_size": 0, "max_key_size": 0})
    clear()
    _mech_flags_mod.TestMechFlags().test_min_le_max_key_size(None, entry)  # type: ignore[arg-type]
    assert get_records() == []
