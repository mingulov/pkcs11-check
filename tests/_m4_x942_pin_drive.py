"""Shared driver for the x942 readback/agreement tails + setup heads characterization pins.

Lifetime: PERMANENT (lives as long as the tails + setup-heads pin files).
Consumer: ``tests/test_m4_rank03_x942_agreement_pins.py`` and
``tests/test_m4_rank11_x942_setup_pins.py`` only.

Drives the six two-party derive tests (three hybrid + three MQV) against
fakes: party import, generic-secret derive, and CKA_VALUE readback are
canned; the ``_assert_x942_bytes`` / ``assert_correct`` verdict calls stay
REAL (wrapped with recorders) so the pins observe true verdict behavior.
"""

from __future__ import annotations

from typing import Any

import pytest

from pkcs11_check.testcases import test_x942_dh as mod

_Case = tuple[str, str, str, str]

CASES: tuple[_Case, ...] = (
    # (class, method, has_mechanism gate, CKM label stem)
    (
        "TestX942DHHybridDerive",
        "test_hybrid_derive_matches_between_parties",
        "X9_42_DH_HYBRID_DERIVE",
        "CKM_X9_42_DH_HYBRID_DERIVE",
    ),
    (
        "TestX942DHHybridDerive",
        "test_hybrid_derive_concatenate_other_info",
        "X9_42_DH_HYBRID_DERIVE",
        "CKM_X9_42_DH_HYBRID_DERIVE",
    ),
    (
        "TestX942DHHybridDerive",
        "test_hybrid_derive_asn1_other_info",
        "X9_42_DH_HYBRID_DERIVE",
        "CKM_X9_42_DH_HYBRID_DERIVE",
    ),
    (
        "TestX942MQVDerive",
        "test_mqv_derive_matches_between_parties",
        "X9_42_MQV_DERIVE",
        "CKM_X9_42_MQV_DERIVE",
    ),
    (
        "TestX942MQVDerive",
        "test_mqv_derive_concatenate_other_info",
        "X9_42_MQV_DERIVE",
        "CKM_X9_42_MQV_DERIVE",
    ),
    (
        "TestX942MQVDerive",
        "test_mqv_derive_asn1_other_info",
        "X9_42_MQV_DERIVE",
        "CKM_X9_42_MQV_DERIVE",
    ),
)

CASE_IDS = [case[1] for case in CASES]

_ALICE = (11, 12, 13, 14, b"alice-pub1", b"alice-pub2")
_BOB = (21, 22, 23, 24, b"bob-pub1", b"bob-pub2")
_ALICE_SECRET = 101
_BOB_SECRET = 102


class RawSession:
    """Minimal ``p11_raw_session`` double: gate passes, raw/sh are opaque."""

    def __init__(self) -> None:
        self.mechanisms: list[str] = []
        self.raw = object()
        self.sh = object()

    def has_mechanism(self, name: str) -> bool:
        self.mechanisms.append(name)
        return True


def drive(
    monkeypatch: pytest.MonkeyPatch,
    case: _Case,
    *,
    alice_value: Any,
    bob_value: Any,
    import_error: BaseException | None = None,
) -> dict[str, Any]:
    """Run one two-party derive test against fakes; return recorded calls."""
    cls_name, method_name, _gate, _stem = case
    recorded: dict[str, Any] = {
        "imports": [],
        "purposes": [],
        "derives": [],
        "readbacks": [],
        "byte_checks": [],
        "agreements": [],
        "destroys": [],
    }
    real_setup = mod._x942_setup_or_xfail
    real_assert_bytes = mod._assert_x942_bytes
    real_assert_correct = getattr(mod, "assert_correct")
    import_calls = 0
    derive_calls = 0

    def _fake_import(rs: Any, first: bytes, second: bytes) -> tuple[Any, ...]:
        nonlocal import_calls
        if import_error is not None:
            raise import_error
        import_calls += 1
        recorded["imports"].append((first, second))
        return _ALICE if import_calls == 1 else _BOB

    def _recording_setup(fn: Any, label: str) -> Any:
        recorded["purposes"].append(label)
        return real_setup(fn, label)

    def _fake_derive(*args: Any, **kwargs: Any) -> int:
        nonlocal derive_calls
        derive_calls += 1
        recorded["derives"].append((args, dict(kwargs)))
        return _ALICE_SECRET if derive_calls == 1 else _BOB_SECRET

    def _fake_readback(raw: Any, sh: Any, handle: int, attr: Any, **kwargs: Any) -> Any:
        recorded["readbacks"].append((handle, attr, dict(kwargs)))
        if handle == _ALICE_SECRET:
            return alice_value
        if handle == _BOB_SECRET:
            return bob_value
        raise AssertionError(f"unexpected readback handle {handle}")

    def _recording_assert_bytes(value: Any, **kwargs: Any) -> None:
        recorded["byte_checks"].append((value, dict(kwargs)))
        real_assert_bytes(value, **kwargs)

    def _recording_assert_correct(*args: Any, **kwargs: Any) -> None:
        recorded["agreements"].append((args, dict(kwargs)))
        real_assert_correct(*args, **kwargs)

    monkeypatch.setattr(mod, "_import_x942_party_keys", _fake_import)
    monkeypatch.setattr(mod, "_x942_setup_or_xfail", _recording_setup)
    monkeypatch.setattr(mod, "_x942_derive_generic_secret", _fake_derive)
    monkeypatch.setattr(mod, "_build_x942_dh2_derive_mech", lambda *a, **k: object())
    monkeypatch.setattr(mod, "_build_x942_mqv_derive_mech", lambda *a, **k: object())
    monkeypatch.setattr(mod, "_read_attr_or_record", _fake_readback)
    monkeypatch.setattr(mod, "_assert_x942_bytes", _recording_assert_bytes)
    monkeypatch.setattr(mod, "assert_correct", _recording_assert_correct)
    monkeypatch.setattr(mod, "destroy_quietly", lambda *a: recorded["destroys"].append(a[2]))

    rs = RawSession()
    getattr(getattr(mod, cls_name)(), method_name)(rs)
    recorded["mechanisms"] = rs.mechanisms
    return recorded


def expect_pass(
    monkeypatch: pytest.MonkeyPatch,
    case: _Case,
    **kwargs: Any,
) -> dict[str, Any]:
    """Drive expecting a clean return; any fail/xfail/skip is a pin failure."""
    try:
        return drive(monkeypatch, case, **kwargs)
    except (
        pytest.fail.Exception,
        pytest.xfail.Exception,
        pytest.skip.Exception,
    ) as exc:
        pytest.fail(f"regression: {case[1]} raised {type(exc).__name__}: {exc}")
