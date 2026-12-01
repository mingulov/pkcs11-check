"""M4 rank-17 characterization pins: C_Login classification blocks (W 76x2).

Lifetime: PERMANENT regression coverage (N-M4-3: pins are not scaffolding;
they stay after the rank-17 extraction lands).
Consumer: the M4 rank-17 extraction (the old/new-PIN classification blocks
in ``_assess_provision_journey`` / ``_assess_provision_persistence`` in
``src/pkcs11_check/testcases/test_so_pin.py``) and the suite.

Frozen ledger (HOLD-1): occurrences at 347-422 (journey) and 641-716
(persistence); fp ``256c8c8e9a6492c5``; both IN-PLACE. The OK/other/missing
arms are already covered by existing tests in
``tests/test_token_admin_contract.py`` (cited in the Phase-B report with
quadruples); these pins close the measured gaps (undefined-RV arms,
uncovered missing-step asserts) and pin full record-field fidelity for the
covered arms.
"""

from __future__ import annotations

import pytest

from pkcs11_check.raw.rv import ckr_name
from pkcs11_check.raw.types_std import (
    CKF_TOKEN_INITIALIZED,
    CKF_USER_PIN_INITIALIZED,
    CKR_GENERAL_ERROR,
    CKR_OK,
    CKR_PIN_INCORRECT,
)
from pkcs11_check.testcases import test_so_pin as sopin
from pkcs11_check.testcases._probes import token_admin

_OK = int(CKR_OK)
_PIN_INCORRECT = int(CKR_PIN_INCORRECT)
_GENERAL_ERROR = int(CKR_GENERAL_ERROR)
_UNDEFINED = 0x7FFFFFFF
_TINIT = int(CKF_TOKEN_INITIALIZED)
_UINIT = int(CKF_USER_PIN_INITIALIZED)

_JOURNEY_LABEL = "QC11c provisioning journey"
_PERSIST_LABEL = "QC11c provisioning persistence"


def _journey_flags() -> tuple[tuple[str, int | None], ...]:
    return (
        ("after_init_token", _TINIT),
        ("after_so_login", _TINIT),
        ("after_init_pin", _TINIT | _UINIT),
        ("after_user_login", _TINIT | _UINIT),
        ("after_set_pin", _TINIT | _UINIT),
        ("end", _TINIT | _UINIT),
    )


def _reached_trace(**overrides: int) -> token_admin.AdminTrace:
    steps = [
        ("init_token", _OK),
        ("setup:open", _OK),
        ("so_login", _OK),
        ("init_pin", _OK),
        ("user_login", _OK),
        ("set_pin", _OK),
        ("old_rejected", _PIN_INCORRECT),
        ("new_accepted", _OK),
        ("create_canary", _OK),
    ]
    by_name = dict(steps)
    by_name.update(overrides)
    return token_admin.AdminTrace(
        steps=tuple(token_admin.AdminStep(name, by_name[name]) for name, _ in steps),
        flags=_journey_flags(),
        pin_bounds=(4, 32),
        inv_objects=(1,),
        ok=True,
        no_slots=False,
        assumption_failed=None,
    )


def _verify_trace(steps: list[tuple[str, int]]) -> token_admin.AdminTrace:
    return token_admin.AdminTrace(
        steps=tuple(token_admin.AdminStep(name, rv) for name, rv in steps),
        flags=(("verify", _TINIT | _UINIT),),
        pin_bounds=(4, 32),
        inv_objects=(1,),
        ok=True,
        no_slots=False,
        assumption_failed=None,
    )


def test_m4_r17_journey_old_accepted_fields() -> None:
    """Journey old-OK record carries lifecycle attribution + canonical expectation."""
    records, reached = sopin._assess_provision_journey(_reached_trace(old_rejected=_OK))
    assert reached is True
    assert len(records) == 1
    record = records[0]
    assert record.reason == "accepted_invalid"
    assert record.kind == "lifecycle"
    assert record.label == f"{_JOURNEY_LABEL}: old_rejected"
    assert record.operation == "C_Login"
    assert record.mechanism is None
    assert record.expected_ckr == ["CKR_PIN_INCORRECT"]
    assert record.actual_ckr == ckr_name(_OK)
    assert "old PIN still accepted after SetPIN" in (record.summary or "")


def test_m4_r17_journey_old_other_fields() -> None:
    """Journey old-other record carries nonspec attribution + the clean RV."""
    records, reached = sopin._assess_provision_journey(
        _reached_trace(old_rejected=_GENERAL_ERROR)
    )
    assert reached is True
    assert len(records) == 1
    record = records[0]
    assert record.reason == "nonspec_reject"
    assert record.label == f"{_JOURNEY_LABEL}: old_rejected"
    assert record.operation == "C_Login"
    assert record.expected_ckr == ["CKR_PIN_INCORRECT"]
    assert record.actual_ckr == ckr_name(_GENERAL_ERROR)


def test_m4_r17_journey_new_refused_fields() -> None:
    """Journey new-refused record carries not_operational + the refusal RV."""
    records, reached = sopin._assess_provision_journey(
        _reached_trace(new_accepted=_GENERAL_ERROR)
    )
    assert reached is True
    assert len(records) == 1
    record = records[0]
    assert record.reason == "not_operational"
    assert record.label == f"{_JOURNEY_LABEL}: new_accepted"
    assert record.operation == "C_Login"
    assert record.actual_ckr == ckr_name(_GENERAL_ERROR)
    assert "new PIN refused" in (record.summary or "")


def test_m4_r17_persistence_old_accepted_fields() -> None:
    """Persistence old-OK record carries lifecycle attribution + restart summary."""
    records = sopin._assess_provision_persistence(
        _verify_trace([("setup:open", _OK), ("old_rejected", _OK), ("new_accepted", _OK)]),
        canary_established=True,
    )
    assert len(records) == 1
    record = records[0]
    assert record.reason == "accepted_invalid"
    assert record.kind == "lifecycle"
    assert record.label == f"{_PERSIST_LABEL}: old_rejected"
    assert record.operation == "C_Login"
    assert "after restart" in (record.summary or "")


def test_m4_r17_persistence_old_other_fields() -> None:
    """Persistence old-other record carries nonspec attribution."""
    records = sopin._assess_provision_persistence(
        _verify_trace(
            [("setup:open", _OK), ("old_rejected", _GENERAL_ERROR), ("new_accepted", _OK)]
        ),
        canary_established=True,
    )
    assert len(records) == 1
    assert records[0].reason == "nonspec_reject"
    assert records[0].label == f"{_PERSIST_LABEL}: old_rejected"
    assert records[0].actual_ckr == ckr_name(_GENERAL_ERROR)


def test_m4_r17_persistence_new_refused_fields() -> None:
    """Persistence new-refused record carries not_operational + restart summary."""
    records = sopin._assess_provision_persistence(
        _verify_trace(
            [
                ("setup:open", _OK),
                ("old_rejected", _PIN_INCORRECT),
                ("new_accepted", _GENERAL_ERROR),
            ]
        ),
        canary_established=True,
    )
    assert len(records) == 1
    assert records[0].reason == "not_operational"
    assert records[0].label == f"{_PERSIST_LABEL}: new_accepted"
    assert "after restart" in (records[0].summary or "")


@pytest.mark.parametrize("func", ["journey", "persistence"])
@pytest.mark.parametrize("step", ["old_rejected", "new_accepted"])
def test_m4_r17_undefined_rv_fails(func: str, step: str) -> None:
    """Undefined old/new RVs fail self_contradiction/metadata on both functions."""
    if func == "journey":
        records, reached = sopin._assess_provision_journey(
            _reached_trace(**{step: _UNDEFINED})
        )
        assert reached is True
    else:
        steps = [("setup:open", _OK), ("old_rejected", _PIN_INCORRECT), ("new_accepted", _OK)]
        steps = [(name, _UNDEFINED if name == step else rv) for name, rv in steps]
        records = sopin._assess_provision_persistence(
            _verify_trace(steps), canary_established=True
        )
    assert len(records) == 1
    assert records[0].reason == "self_contradiction"
    assert records[0].kind == "metadata"
    assert records[0].outcome == "fail"


@pytest.mark.parametrize(
    "case",
    [
        ("journey", "new_accepted"),
        ("persistence", "old_rejected"),
        ("persistence", "new_accepted"),
    ],
    ids=["journey:new", "persistence:old", "persistence:new"],
)
def test_m4_r17_missing_step_asserts(case: tuple[str, str]) -> None:
    """Missing old/new steps are harness bugs (journey-old already covered)."""
    func, step = case
    if func == "journey":
        steps = [
            ("init_token", _OK),
            ("setup:open", _OK),
            ("so_login", _OK),
            ("init_pin", _OK),
            ("user_login", _OK),
            ("set_pin", _OK),
            ("old_rejected", _PIN_INCORRECT),
            ("create_canary", _OK),
        ]
        trace = token_admin.AdminTrace(
            steps=tuple(token_admin.AdminStep(name, rv) for name, rv in steps),
            flags=_journey_flags(),
            pin_bounds=(4, 32),
            inv_objects=(1,),
            ok=True,
            no_slots=False,
            assumption_failed=None,
        )
        with pytest.raises(AssertionError, match=step):
            sopin._assess_provision_journey(trace)
    else:
        kept = [("setup:open", _OK)]
        if step == "new_accepted":
            kept.append(("old_rejected", _PIN_INCORRECT))
        else:
            kept.append(("new_accepted", _OK))
        with pytest.raises(AssertionError, match=step):
            sopin._assess_provision_persistence(
                _verify_trace(kept), canary_established=True
            )
