"""Canonical strongest-record selection shared by every deferred-record reducer.

Pins the canonical ``(outcome, severity, kind, -index)`` selector
(``classification.strongest_record`` / ``classification.raise_strongest``),
the empty/pass-only contracts of both helpers, the deliberately kept
raw-buffer evidence subordering, the SSL/TLS/WTLS exception-compat wrappers,
and the real-caller deltas the unification introduces: one outcome flip
(KEM permission-flag pair) and six headline-selection families.
"""

from __future__ import annotations

import itertools
from typing import Any

import pytest
from _pytest.outcomes import Failed, XFailed

from pkcs11_check import classification as C  # noqa: N812
from pkcs11_check.raw.types_std import (
    CKA_ENCAPSULATE,
    CKR_FUNCTION_FAILED,
    CKR_OK,
)
from pkcs11_check.testcases import test_kem as kem
from pkcs11_check.testcases import test_ssl3 as ssl3
from pkcs11_check.testcases import test_tls12 as tls12
from pkcs11_check.testcases import test_wtls as wtls
from pkcs11_check.testcases.ckr import test_ckr_raw_buffer as raw_buffer

# Spec oracle, re-stated as the pin (deliberately duplicative of the
# implementation tables: a pin that shared the implementation's constants
# could not catch a mistyped table).
_SPEC_OUTCOME_RANK = {"pass": 0, "xfail": 1, "fail": 2}
_SPEC_SEVERITY_RANK = {"INFO": 0, "LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}
_SPEC_KIND_RANK = {"metadata": 1, "lifecycle": 2, "policy": 2, "crypto": 3}


def _record(outcome: str, kind: Any, severity: str, tag: str = "r") -> C.Classification:
    """Build a synthetic record without touching the collector."""
    return C.Classification(
        reason=f"synthetic-{tag}",
        outcome=outcome,
        severity=severity,
        kind=kind,
        label=tag,
        summary=f"{tag}: {outcome}/{kind}/{severity}",
    )


def _spec_key(rec: C.Classification, index: int) -> tuple[int, int, int, int]:
    if rec.outcome == "pass":
        return (0, 0, 0, -index)
    return (
        _SPEC_OUTCOME_RANK.get(rec.outcome, 0),
        _SPEC_SEVERITY_RANK.get(rec.severity, 0),
        _SPEC_KIND_RANK.get(rec.kind or "", 0),
        -index,
    )


def _spec_select(records: list[C.Classification]) -> C.Classification | None:
    if not records:
        return None
    live = [rec for rec in records if rec.outcome != "pass"]
    if not live:
        return records[0]
    best = live[0]
    best_key = _spec_key(best, records.index(best))
    for rec in live[1:]:
        key = _spec_key(rec, records.index(rec))
        if key > best_key:
            best, best_key = rec, key
    return best


def _raised_record(exc: BaseException) -> C.Classification:
    tagged = getattr(exc, "_pkcs11_check_classification", None)
    assert tagged is not None
    return tagged


class TestStrongestRecordSelection:
    def test_empty_returns_none(self) -> None:
        assert C.strongest_record([]) is None

    @pytest.mark.parametrize("outcome", ["pass", "xfail", "fail"])
    def test_singleton_returns_it(self, outcome: str) -> None:
        only = _record(outcome, "metadata", "LOW", "only")
        assert C.strongest_record([only]) is only

    @pytest.mark.parametrize(
        ("winner", "loser"),
        [("fail", "xfail"), ("fail", "pass"), ("xfail", "pass")],
    )
    def test_outcome_ordering_both_positions(self, winner: str, loser: str) -> None:
        # A weaker kind/severity must never rescue a weaker outcome, in either order.
        strong = _record(winner, None, "INFO", "strong")
        weak = _record(loser, "crypto", "CRITICAL", "weak")
        assert C.strongest_record([strong, weak]) is strong
        assert C.strongest_record([weak, strong]) is strong

    @pytest.mark.parametrize("outcome", ["fail", "xfail"])
    def test_severity_breaks_outcome_ties(self, outcome: str) -> None:
        ordered = ["INFO", "LOW", "MEDIUM", "HIGH", "CRITICAL"]
        for low, high in itertools.combinations(ordered, 2):
            weaker = _record(outcome, "crypto", low, "weaker")
            stronger = _record(outcome, None, high, "stronger")
            assert C.strongest_record([weaker, stronger]) is stronger
            assert C.strongest_record([stronger, weaker]) is stronger

    @pytest.mark.parametrize("outcome", ["fail", "xfail"])
    def test_kind_breaks_severity_ties(self, outcome: str) -> None:
        weaker = _record(outcome, "metadata", "HIGH", "weaker")
        stronger = _record(outcome, "crypto", "HIGH", "stronger")
        assert C.strongest_record([weaker, stronger]) is stronger
        assert C.strongest_record([stronger, weaker]) is stronger
        # Lifecycle and policy share a rank: position decides between them.
        lifecycle = _record(outcome, "lifecycle", "HIGH", "lifecycle")
        policy = _record(outcome, "policy", "HIGH", "policy")
        assert C.strongest_record([lifecycle, policy]) is lifecycle
        assert C.strongest_record([policy, lifecycle]) is policy
        # Kind-less and unknown kinds rank below every known kind.
        for weak_kind in (None, "bogus"):
            weak = _record(outcome, weak_kind, "HIGH", "weak")
            assert C.strongest_record([weak, weaker]) is weaker
            assert C.strongest_record([weaker, weak]) is weaker

    def test_first_wins_full_ties(self) -> None:
        first = _record("fail", "metadata", "HIGH", "first")
        second = _record("fail", "metadata", "HIGH", "second")
        assert C.strongest_record([first, second]) is first
        assert C.strongest_record([second, first]) is second

    def test_unknown_severity_ranks_zero(self) -> None:
        # Unknown severities rank 0 (same as INFO): same-kind pairs fall
        # through to position, and any ranked severity wins outright.
        bogus = _record("fail", "crypto", "bogus", "bogus")
        info = _record("fail", "crypto", "INFO", "info")
        assert C.strongest_record([bogus, info]) is bogus
        assert C.strongest_record([info, bogus]) is info
        low = _record("fail", None, "LOW", "low")
        assert C.strongest_record([bogus, low]) is low
        assert C.strongest_record([low, bogus]) is low

    def test_pass_only_returns_first_ignoring_kind(self) -> None:
        # Explicit exception to the tuple ordering: the tuple would rank a
        # kind="policy" pass above a kind-less pass; pass selection ignores
        # severity/kind and keeps the first record.
        first = _record("pass", None, "INFO", "first")
        second = _record("pass", "policy", "INFO", "second")
        assert C.strongest_record([first, second]) is first
        assert C.strongest_record([second, first]) is second

    def test_lattice_sweep_matches_spec_oracle(self) -> None:
        shapes = [
            (outcome, kind, severity)
            for outcome in ("pass", "xfail", "fail")
            for kind in (None, "metadata", "lifecycle", "policy", "crypto", "bogus")
            for severity in ("INFO", "LOW", "MEDIUM", "HIGH", "CRITICAL", "bogus")
        ]
        mismatches: list[str] = []
        cells = 0
        for (o1, k1, s1), (o2, k2, s2) in itertools.product(shapes, shapes):
            for order in (0, 1):
                pair = [(o1, k1, s1), (o2, k2, s2)]
                if order == 1:
                    pair = [pair[1], pair[0]]
                records = [_record(o, k, s, f"r{i}") for i, (o, k, s) in enumerate(pair)]
                got = C.strongest_record(records)
                want = _spec_select(records)
                cells += 1
                assert got is not None and want is not None
                if got.label != want.label and len(mismatches) < 5:
                    mismatches.append(f"[{pair[0]}, {pair[1]}]: got {got.label} want {want.label}")
        assert cells == 2 * len(shapes) ** 2
        assert mismatches == []


class TestRaiseStrongestContract:
    def test_empty_returns_silent_without_emitting(self) -> None:
        assert C.raise_strongest([]) is None
        assert C.get_records() == []

    def test_pass_only_returns_silent_without_emitting(self) -> None:
        records = [
            C.record_as("sanctioned_refusal", kind="policy", label="p0"),
            C.record_as("sanctioned_refusal", label="p1"),
        ]
        assert C.raise_strongest(records) is None
        # Selection is pure: raising nothing must not append anything either.
        assert len(C.get_records()) == 2

    def test_fail_record_raises_failed_once(self) -> None:
        record = C.record_as("wrong_result", kind="crypto", label="crypto-fail")
        with pytest.raises(Failed) as exc_info:
            C.raise_strongest([record])
        assert _raised_record(exc_info.value) is record
        assert len(C.get_records()) == 1

    def test_xfail_record_raises_xfailed_once(self) -> None:
        record = C.record_as("not_operational", kind="policy", label="policy-xfail")
        with pytest.raises(XFailed) as exc_info:
            C.raise_strongest([record])
        assert _raised_record(exc_info.value) is record
        assert len(C.get_records()) == 1

    def test_metadata_fail_beats_crypto_xfail(self) -> None:
        # The R5 demotion bug: a (kind, severity) key ranks the crypto xfail
        # (3,1) above the metadata fail (1,3); the canonical key raises the fail.
        fail = C.record_as("self_contradiction", kind="metadata", label="meta-fail")
        xfail = C.record_as("honest_deviation", kind="crypto", label="crypto-xfail")
        with pytest.raises(Failed) as exc_info:
            C.raise_strongest([xfail, fail])
        assert _raised_record(exc_info.value) is fail
        with pytest.raises(Failed) as exc_info:
            C.raise_strongest([fail, xfail])
        assert _raised_record(exc_info.value) is fail


class TestRawBufferSuborderingKept:
    """The raw-buffer reducer keeps its evidence ranking (pinned whole)."""

    def test_concrete_beats_probe_incomplete_beats_harness_error(self) -> None:
        concrete = C.record_as("wrong_result", kind="metadata", label="concrete")
        incomplete = C.record_as("probe_incomplete", kind="metadata", label="incomplete")
        harness = C.record_as("harness_error", kind="metadata", label="harness")
        assert raw_buffer._raise_strongest([harness, incomplete, concrete]) is concrete
        assert raw_buffer._raise_strongest([harness, concrete, incomplete]) is concrete
        assert raw_buffer._raise_strongest([incomplete, harness]) is incomplete
        assert raw_buffer._raise_strongest([harness, incomplete]) is incomplete

    def test_xfail_leg_keeps_first_concrete_record(self) -> None:
        first = C.record_as("honest_deviation", kind="policy", label="first")
        second = C.record_as("honest_deviation", kind="metadata", label="second")
        assert raw_buffer._raise_strongest([first, second]) is first
        assert raw_buffer._raise_strongest([second, first]) is second

    def test_first_occurrence_wins_within_bucket(self) -> None:
        first = C.record_as("wrong_result", kind="crypto", label="first")
        second = C.record_as("wrong_result", kind="metadata", label="second")
        assert raw_buffer._raise_strongest([first, second]) is first
        assert raw_buffer._raise_strongest([second, first]) is second

    def test_empty_returns_none(self) -> None:
        assert raw_buffer._raise_strongest([]) is None


_TLS_MODULES = {"ssl3": ssl3, "tls12": tls12, "wtls": wtls}


class TestTlsExceptionCompat:
    """SSL/TLS/WTLS keep the tagged-failure contract over canonical selection."""

    @pytest.mark.parametrize("module", ["ssl3", "tls12", "wtls"])
    def test_failure_stays_failed_and_assertion_error_with_tag(self, module: str) -> None:
        mod = _TLS_MODULES[module]
        record = C.record_as("wrong_result", kind="metadata", label="meta-fail")
        with pytest.raises(mod._ClassificationFailureError) as exc_info:
            mod._raise_strongest([record])
        assert isinstance(exc_info.value, Failed)
        assert isinstance(exc_info.value, AssertionError)
        assert _raised_record(exc_info.value) is record

    @pytest.mark.parametrize("module", ["ssl3", "tls12", "wtls"])
    def test_wrapper_selects_canonically(self, module: str) -> None:
        mod = _TLS_MODULES[module]
        fail = C.record_as("self_contradiction", kind="metadata", label="meta-fail")
        xfail = C.record_as("honest_deviation", kind="crypto", label="crypto-xfail")
        with pytest.raises(mod._ClassificationFailureError) as exc_info:
            mod._raise_strongest([xfail, fail])
        assert _raised_record(exc_info.value) is fail

    @pytest.mark.parametrize("module", ["ssl3", "tls12", "wtls"])
    def test_wrapper_empty_returns_silent(self, module: str) -> None:
        assert _TLS_MODULES[module]._raise_strongest([]) is None


class TestRealCallerDeltas:
    """Headline/outcome deltas on caller-exact record shapes (one per family)."""

    def test_kem_permission_pair_raises_failed(self, monkeypatch: pytest.MonkeyPatch) -> None:
        """Live KEM pair: rejected full call after a successful-effect size
        query plus a garbage permission-flag readback must fail, not xfail."""
        import ctypes
        from types import SimpleNamespace

        from pkcs11_check.raw.types_std import CK_OBJECT_HANDLE, CK_ULONG

        monkeypatch.setattr(kem, "_generate_ml_kem_keypair", lambda _rs, **_kw: (11, 12))

        def _encapsulate(
            _sh: int,
            _mech: Any,
            _pub: int,
            _tmpl: Any,
            _count: int,
            ct_ptr: Any,
            ct_len_ptr: Any,
            handle_ptr: Any,
        ) -> int:
            if ct_ptr is None:
                ctypes.cast(ct_len_ptr, ctypes.POINTER(CK_ULONG)).contents.value = 768
                ctypes.cast(handle_ptr, ctypes.POINTER(CK_OBJECT_HANDLE)).contents.value = 21
                return int(CKR_OK)
            ctypes.cast(handle_ptr, ctypes.POINTER(CK_OBJECT_HANDLE)).contents.value = 0
            return int(CKR_FUNCTION_FAILED)

        raw = SimpleNamespace(C_EncapsulateKey=_encapsulate)
        rs = SimpleNamespace(raw=raw, sh=1, has_mechanism=lambda _name: True)
        monkeypatch.setattr(kem, "read_attributes", lambda *_args: {CKA_ENCAPSULATE: 7})
        destroyed: list[int] = []
        monkeypatch.setattr(
            kem, "destroy_quietly", lambda _raw, _sh, handle: destroyed.append(handle)
        )
        with pytest.raises(Failed) as exc_info:
            kem.TestMLKEMNegative().test_encapsulate_missing_permission_flag(rs)
        # XFailed subclasses Failed, so the exception type alone cannot tell
        # the demotion apart: pin the raised record itself (the metadata fail).
        assert not isinstance(exc_info.value, XFailed)
        records = C.get_records()
        assert [record.reason for record in records] == [
            "not_operational",
            "wrong_result",
        ]
        assert _raised_record(exc_info.value) is records[1]
        assert destroyed == [21, 11, 12]

    def test_ike_lifecycle_breaks_high_severity_tie(self) -> None:
        first = C.record_as(
            "self_contradiction",
            kind="metadata",
            label="leg1: undefined CK_RV",
            operation="C_GetAttributeValue",
        )
        second = C.record_as(
            "self_contradiction",
            kind="lifecycle",
            label="leg2: zero handle",
            operation="C_DeriveKey",
        )
        with pytest.raises(Failed) as exc_info:
            C.raise_strongest([first, second])
        assert _raised_record(exc_info.value) is second

    def test_session_pin_legs_prefer_kind_over_leg_order(self) -> None:
        first = C.record_as(
            "accepted_invalid",
            label="leg1: out-of-bounds PIN accepted",
            operation="C_Login",
        )
        second = C.record_as(
            "self_contradiction",
            kind="metadata",
            label="leg2: undefined CK_RV",
            operation="C_Login",
        )
        with pytest.raises(Failed) as exc_info:
            C.raise_strongest([first, second])
        assert _raised_record(exc_info.value) is second

    def test_qc11c_lifecycle_breaks_high_severity_tie(self) -> None:
        first = C.record_as(
            "self_contradiction",
            kind="metadata",
            label="journey: undefined snapshot",
            operation="C_GetTokenInfo",
        )
        second = C.record_as(
            "self_contradiction",
            kind="lifecycle",
            label="journey: canary created-then-gone",
            operation="C_FindObjects",
        )
        with pytest.raises(Failed) as exc_info:
            C.raise_strongest([first, second])
        assert _raised_record(exc_info.value) is second

    def test_qc11c_metadata_breaks_low_severity_tie(self) -> None:
        first = C.record_as(
            "not_operational", label="journey: new PIN refused", operation="C_Login"
        )
        second = C.record_as(
            "honest_deviation",
            kind="metadata",
            label="journey: TOKEN_INITIALIZED unset",
            operation="C_GetTokenInfo",
        )
        with pytest.raises(XFailed) as exc_info:
            C.raise_strongest([first, second])
        assert _raised_record(exc_info.value) is second

    def test_misc_kdf_critical_beats_earlier_high(self) -> None:
        first = C.record_as(
            "self_contradiction",
            kind="metadata",
            label="history contradiction",
            operation="C_GetAttributeValue",
        )
        second = C.record_as(
            "self_contradiction",
            kind="policy",
            label="sealed value readable",
            operation="C_GetAttributeValue",
        )
        with pytest.raises(Failed) as exc_info:
            C.raise_strongest([first, second])
        assert _raised_record(exc_info.value) is second

    def test_error_path_crypto_beats_earlier_metadata_wrong_result(self) -> None:
        first = C.record_as(
            "wrong_result",
            kind="metadata",
            label="modulus metadata malformed",
            operation="C_GetAttributeValue",
        )
        second = C.record_as(
            "accepted_invalid",
            kind="crypto",
            label="accepted invalid RSA input",
            operation="C_Decrypt",
        )
        with pytest.raises(Failed) as exc_info:
            C.raise_strongest([first, second])
        assert _raised_record(exc_info.value) is second

    def test_error_path_harness_beats_metadata_wrong_result(self) -> None:
        first = C.record_as(
            "wrong_result",
            kind="metadata",
            label="modulus metadata malformed",
            operation="C_GetAttributeValue",
        )
        second = C.record_as(
            "harness_error", label="malformed RSA child protocol", operation="C_Decrypt"
        )
        with pytest.raises(Failed) as exc_info:
            C.raise_strongest([first, second])
        assert _raised_record(exc_info.value) is second

    def test_object_policy_critical_beats_inventory_fail(self) -> None:
        first = C.record_as(
            "self_contradiction",
            kind="metadata",
            label="inventory: undefined CK_RV",
            operation="C_FindObjects",
        )
        second = C.record_as(
            "self_contradiction",
            kind="policy",
            label="refused creation matched attempt identity",
            operation="C_CreateObject",
        )
        with pytest.raises(Failed) as exc_info:
            C.raise_strongest([first, second])
        assert _raised_record(exc_info.value) is second
