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
from pkcs11_check.testcases import test_mechanism
from pkcs11_check.testcases.mechanism_catalog import MechanismCatalog, MechEntry
from tests._skip_assert import assert_runs, assert_xfails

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


@pytest.mark.parametrize(
    ("low", "high"), [(16, None), (None, 32), (0, None), (None, 0), (None, None)]
)
def test_missing_bounds_are_not_measured_zero(low: int | None, high: int | None) -> None:
    info = {"flags": 0, "error": "incomplete or changing output", "ckrs": [0, 0]}
    if low is not None:
        info["min_key_size"] = low
    if high is not None:
        info["max_key_size"] = high
    entry = _entry(info)
    clear()
    assert_xfails(_mech_flags_mod.TestMechFlags().test_min_le_max_key_size, None, entry)
    (record,) = get_records()
    assert record.reason == "honest_deviation"
    assert record.kind == "metadata"
    assert record.operation == "C_GetMechanismInfo"
    assert record.detail == {"min_key_size": low, "max_key_size": high, "ckrs": [0, 0]}
    assert (entry.min_key_size, entry.max_key_size) == (low, high)
    assert entry.flags == 0 and entry.info_error is None


def test_bounds_remain_usable_when_flags_are_unconfirmed() -> None:
    entry = _entry({"min_key_size": 16, "max_key_size": 32, "error": "partial", "ckrs": [0, 0]})
    checks = _mech_flags_mod.TestMechFlags()
    clear()
    assert_runs(checks.test_min_le_max_key_size, None, entry)
    assert get_records() == []
    assert_xfails(checks.test_expected_flags_present, None, entry)
    (record,) = get_records()
    assert record.reason == "honest_deviation"
    assert "refused" not in record.summary


@pytest.mark.parametrize("high", [0, 8])
def test_two_measured_inverted_bounds_remain_a_contradiction(high: int) -> None:
    entry = _entry({"flags": 0, "min_key_size": 16, "max_key_size": high})
    clear()
    with pytest.raises(pytest.fail.Exception):
        _mech_flags_mod.TestMechFlags().test_min_le_max_key_size(None, entry)
    (record,) = get_records()
    assert record.reason == "self_contradiction" and record.kind == "metadata"


class _Answer(dict[str, int]):
    unwritten: frozenset[str] = frozenset()


@pytest.mark.parametrize(
    ("name", "wanted"),
    [
        ("CKM_SHA256", "pass"),
        ("CKM_SHA3_512", "pass"),
        ("CKM_GOSTR3411", "pass"),
        ("CKM_SHA256_HMAC", "fail"),
        ("CKM_AES_CBC", "fail"),
    ],
)
def test_the_key_sizes_of_a_digest_mean_nothing(
    monkeypatch: pytest.MonkeyPatch, name: str, wanted: str
) -> None:
    """Both tests that compare the two sizes follow the same rule."""
    info = {"flags": 0, "min_key_size": 16, "max_key_size": 8}
    answer = _Answer(info)
    (entry,) = _catalog({name: info})._entries.values()
    monkeypatch.setattr(test_mechanism, "get_mechanism_list", lambda *_a: [entry.mech_id])
    monkeypatch.setattr(test_mechanism, "get_mechanism_info", lambda *_a, **_k: answer)
    session = SimpleNamespace(raw=None, slot_id=0)
    for test, *arguments in (
        (_mech_flags_mod.TestMechFlags().test_min_le_max_key_size, None, entry),
        (test_mechanism.TestMechanismInfo().test_mechanism_info_has_key_sizes, session),
    ):
        clear()
        if wanted == "pass":
            assert_runs(test, *arguments)
            continue
        with pytest.raises(pytest.fail.Exception):
            test(*arguments)
        assert [record.reason for record in get_records()] == ["self_contradiction"]


def test_refused_confirmation_keeps_the_return_codes() -> None:
    entry = _entry({"error": "incomplete or changing output", "ckrs": [0, 6]})
    clear()
    assert_xfails(_mech_flags_mod.TestMechFlags().test_min_le_max_key_size, None, entry)
    (record,) = get_records()
    assert record.reason == "not_operational"
    assert record.detail["ckrs"] == [0, 6]
