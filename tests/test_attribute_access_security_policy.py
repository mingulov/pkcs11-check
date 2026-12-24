"""Regression tests for the F7 security-policy attribute-access migration.

Covers the four attack-simulation suites migrated in this slice:
``test_api_security.py``, ``test_cve_regression.py``, ``test_tookan.py`` and
``test_unwrap_reimport.py``.  Every test drives the real, migrated production
test method directly (via monkeypatched provider primitives) so the assertion
is on *runtime behavior*, not on the analyzer's diagnostic count.

Three behavior classes are proven per site class:

  1. Red -> green: an omitted attribute produces a structured record (correct
     ``reason``, ``operation == "C_GetAttributeValue"``, ``mechanism is None``,
     ``spec_ref == "PKCS#11 v3.2 · C_GetAttributeValue"``) instead of a
     ``KeyError`` crash or a silently swallowed ``None``.
  2. Continuation: an omission does not prevent independent work in the same
     test, and object handles are still destroyed.
  3. Present-but-malformed / missing-sibling-does-not-mask: where a proven
     policy violation is independently evidenced, a missing sibling attribute
     never downgrades the hard finding.
"""

from __future__ import annotations

import ctypes
from collections.abc import Callable, Generator
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from pkcs11_check import classification as C  # noqa: N812 - existing classification convention
from pkcs11_check.raw.rv import CkrAssertionError
from pkcs11_check.raw.types_std import (
    CKA_DECRYPT,
    CKA_ENCRYPT,
    CKA_EXTRACTABLE,
    CKA_KEY_TYPE,
    CKA_PRIVATE_EXPONENT,
    CKA_SENSITIVE,
    CKA_VALUE,
    CKA_VALUE_LEN,
    CKK_AES,
    CKK_DES3,
    CKR_ATTRIBUTE_TYPE_INVALID,
    CKR_DATA_LEN_RANGE,
    CKR_GENERAL_ERROR,
    CKR_KEY_FUNCTION_NOT_PERMITTED,
    CKR_OK,
    CKR_WRAPPED_KEY_LEN_RANGE,
)
from pkcs11_check.testcases.security import test_api_security as api_sec
from pkcs11_check.testcases.security import test_cve_regression as cve
from pkcs11_check.testcases.security import test_tookan as tookan
from pkcs11_check.testcases.security import test_unwrap_reimport as reimport
from tests._attribute_access_guard import analyze_file

_SECURITY_DIR = Path(__file__).parents[1] / "src" / "pkcs11_check" / "testcases" / "security"
_SPEC_REF = "PKCS#11 v3.2 · C_GetAttributeValue"


@pytest.fixture(autouse=True)
def _clear_classifications() -> Generator[None, None, None]:
    """Reset the recorder and install the stale-mechanism scaffold.

    ``C.clear()`` zeroes ``_active_mechanism``, which would make every
    ``mechanism is None`` assertion in this file pass vacuously.  Installing a
    stale mechanism for EVERY test means a readback record that wrongly inherits
    the ambient mechanism is caught, not silently accepted.
    """
    C.clear()
    C.set_mechanism("CKM_STALE", operation="C_Stale")
    yield
    C.clear()


_OUTCOMES = (pytest.fail.Exception, pytest.xfail.Exception, pytest.skip.Exception)


def _expect_hard_fail(call: Callable[[], None]) -> None:
    """Run a production probe body and require a hard ``fail`` outcome.

    ``pytest.raises(pytest.fail.Exception)`` is NOT enough: an imperative
    ``pytest.xfail()`` raised by the body would propagate, pytest would mark THIS
    test xfailed, and every assertion below would be skipped -- so a downgrade of
    the finding to an xfail would survive silently.
    """
    try:
        call()
    except pytest.fail.Exception:
        return
    except _OUTCOMES as exc:  # pragma: no cover - mutation guard
        pytest.fail(f"expected a hard fail, got {type(exc).__name__}: {exc}")
    pytest.fail("expected a hard fail, but the probe completed")


def _expect_completion(call: Callable[[], None]) -> None:
    """Run a production probe body and require it to complete with no outcome raised.

    Guards against an extra terminal record (a second classify() for one
    observation) silently xfailing the test instead of failing it.
    """
    try:
        call()
    except _OUTCOMES as exc:  # pragma: no cover - mutation guard
        pytest.fail(f"expected the probe to complete, got {type(exc).__name__}: {exc}")


def _session(**extra: Any) -> SimpleNamespace:
    defaults: dict[str, Any] = {"raw": object(), "sh": 1}
    defaults.update(extra)
    return SimpleNamespace(**defaults)


# ---------------------------------------------------------------------------
# Analyzer-clean prevention guards (one per owned production file).
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "filename",
    [
        "test_api_security.py",
        "test_cve_regression.py",
        "test_tookan.py",
        "test_unwrap_reimport.py",
    ],
)
def test_security_policy_files_are_analyzer_clean(filename: str) -> None:
    """The F7 security-policy migration remains covered by the prevention gate."""
    assert analyze_file(_SECURITY_DIR / filename) == []


# ---------------------------------------------------------------------------
# test_api_security.py
# ---------------------------------------------------------------------------


def test_encrypt_disabled_missing_readback_is_structured_and_cleans_up(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A single dependent check: a missing CKA_ENCRYPT readback records and returns."""
    monkeypatch.setattr(api_sec, "_gen_api_security_aes_key", lambda *_a, **_k: 501)
    monkeypatch.setattr(api_sec, "read_attributes", lambda *_a, **_k: {})
    destroyed: list[int] = []
    monkeypatch.setattr(api_sec, "destroy_quietly", lambda _raw, _sh, h: destroyed.append(h))

    _expect_completion(
        lambda: api_sec.TestKeyUsageRestrictions().test_encrypt_disabled_removes_capability(
            _session()
        )
    )

    assert destroyed == [501]
    records = C.get_records()
    assert len(records) == 1
    rec = records[0]
    assert rec.reason == "not_operational"
    assert rec.kind == "policy"
    assert rec.operation == "C_GetAttributeValue"
    assert rec.mechanism is None
    assert rec.spec_ref == _SPEC_REF


def test_decrypt_only_key_missing_decrypt_does_not_mask_encrypt_check(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Two independent checks: a missing CKA_DECRYPT must not hide a CKA_ENCRYPT break."""
    monkeypatch.setattr(api_sec, "_gen_api_security_aes_key", lambda *_a, **_k: 502)
    # CKA_DECRYPT omitted; CKA_ENCRYPT present but WRONG (True instead of False).
    monkeypatch.setattr(api_sec, "read_attributes", lambda *_a, **_k: {CKA_ENCRYPT: True})
    destroyed: list[int] = []
    monkeypatch.setattr(api_sec, "destroy_quietly", lambda _raw, _sh, h: destroyed.append(h))

    with pytest.raises(AssertionError):
        api_sec.TestKeyUsageRestrictions().test_decrypt_only_key(_session())

    # Cleanup still ran despite the AssertionError raised by the independent
    # CKA_ENCRYPT check.
    assert destroyed == [502]
    records = C.get_records()
    assert len(records) == 1
    assert records[0].reason == "not_operational"
    assert records[0].operation == "C_GetAttributeValue"
    assert records[0].mechanism is None
    assert records[0].spec_ref == _SPEC_REF


def test_sensitive_value_absent_is_a_silent_pass_not_a_deviation(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """CKA_VALUE correctly absent on a SENSITIVE key must not be recorded as a deviation."""
    monkeypatch.setattr(api_sec, "_gen_api_security_aes_key", lambda *_a, **_k: 503)
    monkeypatch.setattr(api_sec, "read_attributes", lambda *_a, **_k: {})
    destroyed: list[int] = []
    monkeypatch.setattr(api_sec, "destroy_quietly", lambda _raw, _sh, h: destroyed.append(h))

    _expect_completion(
        lambda: api_sec.TestSensitiveExtraction().test_sensitive_key_value_not_readable(_session())
    )

    assert destroyed == [503]
    # The secure default (protection held) is not a deviation: nothing recorded.
    assert C.get_records() == []


def test_sensitive_value_present_is_a_hard_fail_not_a_crash(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """CKA_VALUE readable on a SENSITIVE key is the finding: a structured hard fail."""
    monkeypatch.setattr(api_sec, "_gen_api_security_aes_key", lambda *_a, **_k: 504)
    monkeypatch.setattr(api_sec, "read_attributes", lambda *_a, **_k: {CKA_VALUE: b"leaked"})
    destroyed: list[int] = []
    monkeypatch.setattr(api_sec, "destroy_quietly", lambda _raw, _sh, h: destroyed.append(h))

    _expect_hard_fail(
        lambda: api_sec.TestSensitiveExtraction().test_sensitive_key_value_not_readable(_session())
    )

    assert destroyed == [504]
    records = C.get_records()
    assert len(records) == 1
    assert records[0].reason == "self_contradiction"
    assert records[0].kind == "policy"
    assert records[0].operation == "C_GetAttributeValue"


def _patch_wrap_decrypt_oracle(
    monkeypatch: pytest.MonkeyPatch, attrs: dict[Any, Any], destroyed: list[int]
) -> None:
    monkeypatch.setattr(api_sec, "_oracle_mechanism", lambda _rs: api_sec._ORACLE_ECB)
    monkeypatch.setattr(api_sec, "_skip_unless_mechanism", lambda *_a, **_k: None)
    monkeypatch.setattr(api_sec, "require_operational_aes_keygen", lambda *_a, **_k: None)
    monkeypatch.setattr(api_sec, "_raw_gen_aes_key", lambda *_a, **_k: 511)  # dual_key_h
    monkeypatch.setattr(api_sec, "_gen_api_security_aes_key", lambda *_a, **_k: 512)  # target_h
    monkeypatch.setattr(api_sec, "wrap_key", lambda *_a, **_k: b"wrapped")
    monkeypatch.setattr(api_sec, "decrypt_single", lambda *_a, **_k: b"0123456789abcdef")
    monkeypatch.setattr(api_sec, "read_attributes", lambda *_a, **_k: attrs)
    monkeypatch.setattr(api_sec, "destroy_quietly", lambda _raw, _sh, h: destroyed.append(h))


def test_wrap_decrypt_oracle_missing_claim_readback_stays_a_hard_policy_finding(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Recovered key material stays a hard finding when the claim readback is absent.

    The module ACCEPTED a ``CKA_EXTRACTABLE=False`` template at C_GenerateKey;
    that acceptance is the claim.  An unreadable ``CKA_EXTRACTABLE`` must not
    downgrade a proven wrap-then-decrypt key extraction to an xfail/LOW.
    """
    destroyed: list[int] = []
    _patch_wrap_decrypt_oracle(monkeypatch, {}, destroyed)  # CKA_EXTRACTABLE gone

    _expect_hard_fail(
        lambda: api_sec.TestWrapDecryptOracle().test_wrap_decrypt_combination_prevented(_session())
    )

    assert destroyed == [512, 511]
    records = C.get_records()
    assert [r.reason for r in records] == ["not_operational", "self_contradiction"]
    assert records[0].operation == "C_GetAttributeValue"
    assert records[0].mechanism is None
    assert records[0].spec_ref == _SPEC_REF
    assert records[1].kind == "policy"


def test_wrap_decrypt_oracle_observed_extractable_true_is_an_honest_deviation(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """An OBSERVED CKA_EXTRACTABLE=True is a real non-claim: xfail, not a hard fail.

    This is the other half of the oracle -- the creation-acceptance fallback must
    not turn every provider into a policy violator.
    """
    destroyed: list[int] = []
    _patch_wrap_decrypt_oracle(monkeypatch, {CKA_EXTRACTABLE: True}, destroyed)

    with pytest.raises(pytest.xfail.Exception):
        api_sec.TestWrapDecryptOracle().test_wrap_decrypt_combination_prevented(_session())

    assert destroyed == [512, 511]
    assert [r.reason for r in C.get_records()] == ["honest_deviation"]


def test_private_key_missing_sensitive_does_not_mask_exponent_exposure(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A readable RSA private exponent stays a hard policy finding.

    ``CKA_SENSITIVE`` is omitted; the sibling ``CKA_EXTRACTABLE=False`` claim and
    the readable ``CKA_PRIVATE_EXPONENT`` are independently present, so the
    self-contradiction must still fire -- and the omission is recorded exactly
    once (by ``attr_or_record``), not twice.
    """
    monkeypatch.setattr(api_sec, "_gen_api_security_rsa_keypair", lambda *_a, **_k: (521, 522))
    monkeypatch.setattr(
        api_sec,
        "read_attributes",
        lambda *_a, **_k: {CKA_EXTRACTABLE: False, CKA_PRIVATE_EXPONENT: b"\xd0" * 32},
    )
    destroyed: list[int] = []
    monkeypatch.setattr(api_sec, "destroy_quietly", lambda _raw, _sh, h: destroyed.append(h))

    _expect_hard_fail(
        lambda: api_sec.TestSensitiveExtraction().test_private_key_not_extractable(_session())
    )

    assert destroyed == [521, 522]
    records = C.get_records()
    assert [r.reason for r in records] == ["not_operational", "self_contradiction"]
    assert records[0].label == "RSA private-key CKA_SENSITIVE readback"
    assert records[0].operation == "C_GetAttributeValue"
    assert records[0].mechanism is None
    assert records[0].spec_ref == _SPEC_REF
    assert records[1].kind == "policy"
    # The omission is NOT rendered as a value the provider never returned.
    assert "CKA_SENSITIVE=<unavailable>" in (records[1].summary or "")


def test_private_key_missing_protection_readback_is_recorded_once(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Each independent omission is its own single record: absence must not ALSO fire
    the malformed classify for that same attribute.

    N16: CKA_PRIVATE_EXPONENT's own absence used to be read via a bare membership
    check (bypassing attr_or_record), so a correctly-protected key produced ZERO
    report.jsonl record for it. It must now be its own visible record too --
    "recorded once" is a per-attribute invariant, not a per-test one.
    """
    monkeypatch.setattr(api_sec, "_gen_api_security_rsa_keypair", lambda *_a, **_k: (525, 526))
    # CKA_SENSITIVE omitted; CKA_EXTRACTABLE present; the exponent is correctly
    # NOT returned, so there is no contradiction -- only the two omissions.
    monkeypatch.setattr(api_sec, "read_attributes", lambda *_a, **_k: {CKA_EXTRACTABLE: False})
    monkeypatch.setattr(api_sec, "destroy_quietly", lambda *_a, **_k: None)

    _expect_completion(
        lambda: api_sec.TestSensitiveExtraction().test_private_key_not_extractable(_session())
    )

    records = C.get_records()
    assert [r.reason for r in records] == ["not_operational", "honest_deviation"]
    assert records[0].label == "RSA private-key CKA_SENSITIVE readback"
    assert records[1].label == "RSA private-key CKA_PRIVATE_EXPONENT readback"
    # No CKR was actually observed for the exponent's absence (the mock returns a
    # plain dict with no refusals channel) -- none may be invented.
    assert records[1].actual_ckr is None


def test_private_key_malformed_protection_readback_is_recorded_once(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A PRESENT-but-malformed protection attribute is still its own record.

    The mock returns the same dict for every ``read_attributes`` call, so
    CKA_PRIVATE_EXPONENT is also absent from it -- that absence is now its own
    visible record too (N16), ahead of the malformed-policy-readback record.
    """
    monkeypatch.setattr(api_sec, "_gen_api_security_rsa_keypair", lambda *_a, **_k: (523, 524))
    monkeypatch.setattr(
        api_sec,
        "read_attributes",
        lambda *_a, **_k: {CKA_SENSITIVE: b"\x01", CKA_EXTRACTABLE: False},
    )
    monkeypatch.setattr(api_sec, "destroy_quietly", lambda *_a, **_k: None)

    with pytest.raises(pytest.xfail.Exception):
        api_sec.TestSensitiveExtraction().test_private_key_not_extractable(_session())

    records = C.get_records()
    assert [r.reason for r in records] == ["honest_deviation", "honest_deviation"]
    assert records[0].label == "RSA private-key CKA_PRIVATE_EXPONENT readback"
    assert records[1].label == "RSA private-key protection attributes malformed"


def test_non_extractable_value_present_is_a_hard_fail(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """CKA_VALUE readable on a non-extractable key is the finding, not a crash."""
    monkeypatch.setattr(api_sec, "_gen_api_security_aes_key", lambda *_a, **_k: 531)
    monkeypatch.setattr(api_sec, "read_attributes", lambda *_a, **_k: {CKA_VALUE: b"leaked"})
    destroyed: list[int] = []
    monkeypatch.setattr(api_sec, "destroy_quietly", lambda _raw, _sh, h: destroyed.append(h))

    _expect_hard_fail(
        lambda: api_sec.TestKeyUsageRestrictions().test_non_extractable_enforced(_session())
    )

    assert destroyed == [531]
    records = C.get_records()
    assert len(records) == 1
    assert records[0].reason == "self_contradiction"
    assert records[0].kind == "policy"
    assert records[0].label == "CKA_VALUE readable on non-extractable key"


def test_non_extractable_value_absent_records_nothing(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A correctly-protected key omits CKA_VALUE: the secure default, not a deviation."""
    monkeypatch.setattr(api_sec, "_gen_api_security_aes_key", lambda *_a, **_k: 532)
    monkeypatch.setattr(api_sec, "read_attributes", lambda *_a, **_k: {})
    destroyed: list[int] = []
    monkeypatch.setattr(api_sec, "destroy_quietly", lambda _raw, _sh, h: destroyed.append(h))

    _expect_completion(
        lambda: api_sec.TestKeyUsageRestrictions().test_non_extractable_enforced(_session())
    )

    assert destroyed == [532]
    assert C.get_records() == []


def test_copy_escalation_missing_source_claim_stays_a_hard_policy_finding(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """An escalated copy that exposes CKA_VALUE is a hard finding without the readback.

    The source key was CREATED with ``CKA_EXTRACTABLE=False`` and the module
    accepted it; an unreadable source attribute must not downgrade the proven
    escalation-plus-exposure.
    """
    monkeypatch.setattr(api_sec, "_gen_api_security_aes_key", lambda *_a, **_k: 541)
    monkeypatch.setattr(api_sec, "copy_object", lambda *_a, **_k: 542)
    # First read: source CKA_EXTRACTABLE omitted.  Second read: the copy's
    # CKA_VALUE is readable -- the material actually escaped.
    reads = iter([{}, {CKA_VALUE: b"leaked-material"}])
    monkeypatch.setattr(api_sec, "read_attributes", lambda *_a, **_k: next(reads))
    destroyed: list[int] = []
    monkeypatch.setattr(api_sec, "destroy_quietly", lambda _raw, _sh, h: destroyed.append(h))

    _expect_hard_fail(
        lambda: api_sec.TestAttributeLaunderingViaCopy().test_copy_cannot_escalate_extractable(
            _session()
        )
    )

    assert destroyed == [542, 541]
    records = C.get_records()
    assert [r.reason for r in records] == ["not_operational", "self_contradiction"]
    assert records[0].operation == "C_GetAttributeValue"
    assert records[0].mechanism is None
    assert records[0].spec_ref == _SPEC_REF
    assert records[1].kind == "policy"


def test_copy_downgrade_sensitive_exposing_value_is_a_hard_fail(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A copy that downgrades CKA_SENSITIVE and exposes CKA_VALUE stays a hard fail."""
    monkeypatch.setattr(api_sec, "_gen_api_security_aes_key", lambda *_a, **_k: 551)
    monkeypatch.setattr(api_sec, "copy_object", lambda *_a, **_k: 552)
    monkeypatch.setattr(api_sec, "read_attributes", lambda *_a, **_k: {CKA_VALUE: b"leaked"})
    destroyed: list[int] = []
    monkeypatch.setattr(api_sec, "destroy_quietly", lambda _raw, _sh, h: destroyed.append(h))

    _expect_hard_fail(
        lambda: api_sec.TestAttributeLaunderingViaCopy().test_copy_cannot_downgrade_sensitive(
            _session()
        )
    )

    assert destroyed == [552, 551]
    records = C.get_records()
    assert len(records) == 1
    assert records[0].reason == "self_contradiction"
    assert records[0].kind == "policy"
    assert records[0].operation == "C_CopyObject"


# ---------------------------------------------------------------------------
# test_cve_regression.py
# ---------------------------------------------------------------------------


def test_roca_modulus_missing_is_structured_and_cleans_up_both_handles(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A missing CKA_MODULUS records and returns before the ROCA math runs."""
    monkeypatch.setattr(cve, "_gen_cve_rsa_keypair_or_xfail", lambda *_a, **_k: (601, 602))
    monkeypatch.setattr(cve, "read_attributes", lambda *_a, **_k: {})
    destroyed: list[int] = []
    monkeypatch.setattr(cve, "destroy_quietly", lambda _raw, _sh, h: destroyed.append(h))

    _expect_completion(lambda: cve.TestROCAFingerprint().test_rsa_modulus_not_roca(_session()))

    assert destroyed == [601, 602]
    records = C.get_records()
    assert len(records) == 1
    rec = records[0]
    assert rec.reason == "not_operational"
    assert rec.kind == "metadata"
    assert rec.operation == "C_GetAttributeValue"
    assert rec.mechanism is None
    assert rec.spec_ref == _SPEC_REF


def test_tookan_unwrap_missing_sensitive_does_not_mask_extractable_violation(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A proven CKA_EXTRACTABLE=True violation must fire even if CKA_SENSITIVE is unreadable."""
    handles = iter([701, 702])
    monkeypatch.setattr(cve, "gen_aes_key", lambda *_a, **_k: next(handles))
    monkeypatch.setattr(cve, "wrap_key_recipe", lambda *_a, **_k: b"wrapped")
    monkeypatch.setattr(cve, "unwrap_key", lambda *_a, **_k: 703)
    # CKA_EXTRACTABLE present and violating; CKA_SENSITIVE omitted entirely.
    monkeypatch.setattr(cve, "read_attributes", lambda *_a, **_k: {CKA_EXTRACTABLE: True})
    destroyed: list[int] = []
    monkeypatch.setattr(cve, "destroy_quietly", lambda _raw, _sh, h: destroyed.append(h))

    session = _session(has_mechanism=lambda _n: True)
    _expect_hard_fail(
        lambda: cve.TestTookanUnwrapAttrs().test_unwrapped_key_preserves_extractable(session)
    )

    assert destroyed == [703, 701, 702]
    records = C.get_records()
    # Exactly two records: one per observation.  The omitted CKA_SENSITIVE is
    # recorded once by attr_or_record() -- the "protection readback" classify no
    # longer double-counts the same omission.
    assert [r.reason for r in records] == ["not_operational", "self_contradiction"]
    assert records[0].label == "Tookan unwrapped key CKA_SENSITIVE readback"
    assert records[0].kind == "policy"
    assert records[0].operation == "C_GetAttributeValue"
    assert records[0].mechanism is None
    assert records[0].spec_ref == _SPEC_REF
    assert records[1].kind == "policy"
    assert records[1].operation == "C_GetAttributeValue"
    assert "CKA_SENSITIVE=<unavailable>" in (records[1].summary or "")


def test_unwrapped_key_partial_readback_records_each_omission_once(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """One omission, one record -- absence must not ALSO fire the malformed classify."""
    handles = iter([721, 722])
    monkeypatch.setattr(cve, "gen_aes_key", lambda *_a, **_k: next(handles))
    monkeypatch.setattr(cve, "wrap_key_recipe", lambda *_a, **_k: b"wrapped")
    monkeypatch.setattr(cve, "unwrap_key", lambda *_a, **_k: 723)
    # CKA_EXTRACTABLE present and honoring the template; CKA_SENSITIVE omitted.
    monkeypatch.setattr(cve, "read_attributes", lambda *_a, **_k: {CKA_EXTRACTABLE: False})
    destroyed: list[int] = []
    monkeypatch.setattr(cve, "destroy_quietly", lambda _raw, _sh, h: destroyed.append(h))

    session = _session(has_mechanism=lambda _n: True)
    _expect_completion(
        lambda: cve.TestTookanUnwrapAttrs().test_unwrapped_key_preserves_extractable(session)
    )

    assert destroyed == [723, 721, 722]
    records = C.get_records()
    assert [r.reason for r in records] == ["not_operational"]
    assert records[0].label == "Tookan unwrapped key CKA_SENSITIVE readback"


def test_unwrapped_key_malformed_readback_is_still_recorded(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A PRESENT-but-malformed protection value keeps its own metadata record."""
    handles = iter([731, 732])
    monkeypatch.setattr(cve, "gen_aes_key", lambda *_a, **_k: next(handles))
    monkeypatch.setattr(cve, "wrap_key_recipe", lambda *_a, **_k: b"wrapped")
    monkeypatch.setattr(cve, "unwrap_key", lambda *_a, **_k: 733)
    monkeypatch.setattr(
        cve,
        "read_attributes",
        lambda *_a, **_k: {CKA_EXTRACTABLE: False, CKA_SENSITIVE: b"\x01"},
    )
    monkeypatch.setattr(cve, "destroy_quietly", lambda *_a, **_k: None)

    session = _session(has_mechanism=lambda _n: True)
    with pytest.raises(pytest.xfail.Exception):
        cve.TestTookanUnwrapAttrs().test_unwrapped_key_preserves_extractable(session)

    records = C.get_records()
    assert [r.reason for r in records] == ["honest_deviation"]
    assert records[0].label == "Tookan unwrapped key protection readback"
    assert "malformed" in (records[0].summary or "")


# ---------------------------------------------------------------------------
# R3-1: the real Tookan oracle under an unattributed aggregate refusal.
# ---------------------------------------------------------------------------
# Unlike the tests above, these do NOT stub read_attributes: a fake
# provider answers the real paired read (and the real single re-reads),
# and the assertions are on the real oracle's verdict.


def _patch_tookan_scaffold(
    monkeypatch: pytest.MonkeyPatch, destroyed: list[int], first_handle: int
) -> None:
    handles = iter([first_handle, first_handle + 1])
    monkeypatch.setattr(cve, "gen_aes_key", lambda *_a, **_k: next(handles))
    monkeypatch.setattr(cve, "wrap_key_recipe", lambda *_a, **_k: b"wrapped")
    monkeypatch.setattr(cve, "unwrap_key", lambda *_a, **_k: first_handle + 2)
    monkeypatch.setattr(cve, "destroy_quietly", lambda _raw, _sh, h: destroyed.append(h))


class _PairedRefusalRaw:
    """Fake provider: refuses paired reads, answers singles per ``single_rv``.

    ``paired_writes`` maps attribute type to the bytes written on the
    paired data call (absent means untouched); ``single_writes`` is the
    same for single calls. Every length is one byte (bool flags).
    """

    def __init__(
        self,
        *,
        single_rv: int,
        paired_writes: dict[int, bytes],
        single_writes: dict[int, bytes],
    ) -> None:
        self._single_rv = single_rv
        self._paired_writes = paired_writes
        self._single_writes = single_writes

    def C_GetAttributeValue(self, _session: int, _handle: int, tmpl: Any, count: int) -> int:  # noqa: N802
        attrs = [int(tmpl[i].type) for i in range(count)]
        if tmpl[0].pValue is None:
            for i in range(count):
                tmpl[i].ulValueLen = 1
            return int(CKR_ATTRIBUTE_TYPE_INVALID) if count == 2 else self._single_rv
        writes = self._paired_writes if count == 2 else self._single_writes
        for i in range(count):
            blob = writes.get(attrs[i])
            if blob is not None:
                ctypes.memmove(tmpl[i].pValue, blob, len(blob))
            tmpl[i].ulValueLen = 1
        return int(CKR_ATTRIBUTE_TYPE_INVALID) if count == 2 else self._single_rv


def test_tookan_unwrap_contradiction_survives_unattributed_aggregate_refusal(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """R3-1: genuine EXTRACTABLE=True under an unattributed refusal still fails hard.

    The provider refuses the paired read without a sentinel but writes
    contradicting bytes, then answers both single re-reads cleanly. The
    re-read proves the values genuine, so the oracle's
    self-contradiction fires instead of a not_operational xfail.
    """
    destroyed: list[int] = []
    _patch_tookan_scaffold(monkeypatch, destroyed, 801)
    true = b"\x01"
    false = b"\x00"
    raw = _PairedRefusalRaw(
        single_rv=int(CKR_OK),
        paired_writes={int(CKA_EXTRACTABLE): true, int(CKA_SENSITIVE): false},
        single_writes={int(CKA_EXTRACTABLE): true, int(CKA_SENSITIVE): false},
    )
    session = _session(raw=raw, has_mechanism=lambda _n: True)
    _expect_hard_fail(
        lambda: cve.TestTookanUnwrapAttrs().test_unwrapped_key_preserves_extractable(session)
    )

    assert destroyed == [803, 801, 802]
    records = C.get_records()
    assert records[-1].reason == "self_contradiction"
    assert records[-1].outcome == "fail"
    assert "contradicting its requested protection" in (records[-1].summary or "")


def test_tookan_unwrap_unwritten_readback_stays_withheld(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """R3-1: unwritten paired bytes under refusal stay withheld (no fabrication).

    Neither the paired call nor the single re-reads write anything, so
    both attributes withhold and the oracle completes with two
    not_operational records -- never a fail tripped by fabricated zeros
    (the 0.3.6 shape decoded FALSE/FALSE and fired the
    sensitive_after-is-False arm).
    """
    destroyed: list[int] = []
    _patch_tookan_scaffold(monkeypatch, destroyed, 811)
    raw = _PairedRefusalRaw(
        single_rv=int(CKR_ATTRIBUTE_TYPE_INVALID),
        paired_writes={},
        single_writes={},
    )
    session = _session(raw=raw, has_mechanism=lambda _n: True)
    _expect_completion(
        lambda: cve.TestTookanUnwrapAttrs().test_unwrapped_key_preserves_extractable(session)
    )

    assert destroyed == [813, 811, 812]
    records = C.get_records()
    assert [record.reason for record in records] == ["not_operational", "not_operational"]


def test_tookan_unwrap_paired_only_leak_is_recorded_loud(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """R3-1: paired-written bytes with refused re-reads record self-contradiction.

    The EXTRACTABLE byte is written on the paired call only; both single
    re-reads refuse without writing. The oracle cannot measure (both
    attributes missing) but the proven paired write records a
    fail-outcome self-contradiction, never a quiet xfail.
    """
    destroyed: list[int] = []
    _patch_tookan_scaffold(monkeypatch, destroyed, 821)
    raw = _PairedRefusalRaw(
        single_rv=int(CKR_ATTRIBUTE_TYPE_INVALID),
        paired_writes={int(CKA_EXTRACTABLE): b"\x01"},
        single_writes={},
    )
    session = _session(raw=raw, has_mechanism=lambda _n: True)
    _expect_completion(
        lambda: cve.TestTookanUnwrapAttrs().test_unwrapped_key_preserves_extractable(session)
    )

    assert destroyed == [823, 821, 822]
    records = C.get_records()
    assert [record.reason for record in records] == ["self_contradiction", "not_operational"]
    assert records[0].outcome == "fail"
    assert records[0].detail is not None
    assert records[0].detail.get("leaked_len") == 1


def _patch_unbound_unwrap(
    monkeypatch: pytest.MonkeyPatch,
    source_attrs: dict[Any, Any],
    result_attrs: dict[Any, Any],
    destroyed: list[int],
) -> Any:
    handles = iter([711, 712])
    reads = iter([source_attrs, result_attrs])
    monkeypatch.setattr(cve, "gen_aes_key", lambda *_a, **_k: next(handles))
    monkeypatch.setattr(cve, "wrap_key_recipe", lambda *_a, **_k: b"wrapped")
    monkeypatch.setattr(cve, "unwrap_key", lambda *_a, **_k: 713)
    monkeypatch.setattr(cve, "read_attributes", lambda *_a, **_k: next(reads))
    monkeypatch.setattr(cve, "destroy_quietly", lambda _raw, _sh, h: destroyed.append(h))
    return _session(has_mechanism=lambda _n: True)


def test_unbound_unwrap_missing_sibling_does_not_mask_protected_material_exposure(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """An observed protective attribute + readable CKA_VALUE stays a hard finding.

    ``CKA_EXTRACTABLE`` is omitted entirely; ``CKA_SENSITIVE=True`` and a nonempty
    ``CKA_VALUE`` on the SAME object are independent evidence of the
    self-contradiction, so the missing sibling must not gate it.
    """
    destroyed: list[int] = []
    session = _patch_unbound_unwrap(
        monkeypatch,
        {CKA_SENSITIVE: True, CKA_EXTRACTABLE: True},
        {CKA_SENSITIVE: True, CKA_VALUE: b"leaked-material"},
        destroyed,
    )

    _expect_hard_fail(
        lambda: cve.TestTookanUnwrapAttrs().test_unwrapped_key_cannot_unset_sensitive(session)
    )

    assert destroyed == [713, 711, 712]
    records = C.get_records()
    # One record for the omitted result CKA_EXTRACTABLE, then the hard finding.
    assert [r.reason for r in records] == ["not_operational", "self_contradiction"]
    assert records[0].label == "Tookan unbound unwrap result CKA_EXTRACTABLE readback"
    assert records[0].kind == "policy"
    assert records[0].operation == "C_GetAttributeValue"
    assert records[0].mechanism is None
    assert records[0].spec_ref == _SPEC_REF
    assert records[1].kind == "policy"
    assert records[1].label == "Tookan unbound unwrap result exposes protected key material"
    assert "CKA_EXTRACTABLE=<unavailable>" in (records[1].summary or "")


def test_unbound_unwrap_honored_template_records_only_the_omissions(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A conformant unbound unwrap is not turned into a deviation by the oracle.

    The result honors the caller template exactly, so no template-honouring
    deviation is invented. The two source-key omissions are recorded, and so
    is the result key's CKA_VALUE omission -- the CKA_SENSITIVE/CKA_EXTRACTABLE
    attr_or_record() calls on the result read DIFFERENT attributes and do not
    cover CKA_VALUE, so recording it here is what makes its absence visible;
    each omission is still recorded exactly once.
    """
    destroyed: list[int] = []
    session = _patch_unbound_unwrap(
        monkeypatch,
        {},  # source claims unreadable: posture-only evidence
        {CKA_SENSITIVE: False, CKA_EXTRACTABLE: True},  # CKA_VALUE also omitted
        destroyed,
    )

    _expect_completion(
        lambda: cve.TestTookanUnwrapAttrs().test_unwrapped_key_cannot_unset_sensitive(session)
    )

    assert destroyed == [713, 711, 712]
    records = C.get_records()
    assert [r.reason for r in records] == [
        "honest_deviation",
        "honest_deviation",
        "honest_deviation",
    ]
    assert [r.kind for r in records] == ["metadata", "metadata", "metadata"]
    assert records[0].label == "Tookan unbound unwrap source key CKA_SENSITIVE readback"
    assert records[0].mechanism is None
    assert records[0].spec_ref == _SPEC_REF
    assert records[2].label == "Tookan unbound unwrap result CKA_VALUE readback"
    assert records[2].actual_ckr is None


# ---------------------------------------------------------------------------
# test_tookan.py
# ---------------------------------------------------------------------------


def test_sensitive_preserved_baseline_missing_still_performs_the_copy(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A missing baseline disables only the baseline check -- the probe still runs.

    The copy must still be created and its ``CKA_SENSITIVE`` still observed:
    otherwise a module that omits the baseline attribute but loses SENSITIVE on
    the copy (the Tookan vector) would never be probed at all.
    """
    monkeypatch.setattr(tookan, "gen_aes_key_or_xfail", lambda *_a, **_k: 801)
    # Baseline omitted; the COPY reports CKA_SENSITIVE=False -- SENSITIVE lost.
    reads = iter([{}, {CKA_SENSITIVE: False}])
    monkeypatch.setattr(tookan, "read_attributes", lambda *_a, **_k: next(reads))
    copied: list[int] = []

    def _copy(_raw: Any, _sh: int, _h: int, _attrs: Any) -> int:
        copied.append(804)
        return 804

    monkeypatch.setattr(tookan, "copy_object", _copy)
    destroyed: list[int] = []
    monkeypatch.setattr(tookan, "destroy_quietly", lambda _raw, _sh, h: destroyed.append(h))

    with pytest.raises(AssertionError, match="SENSITIVE flag lost on copy"):
        tookan.TestSensitivePreservation().test_sensitive_preserved_on_copy(_session())

    assert copied == [804], "the copy must still be created when the baseline is missing"
    assert destroyed == [804, 801]
    records = C.get_records()
    assert len(records) == 1
    assert records[0].reason == "not_operational"
    assert records[0].kind == "policy"
    assert records[0].label == "CKA_SENSITIVE=True readback (pre-copy baseline)"
    assert records[0].operation == "C_GetAttributeValue"
    assert records[0].mechanism is None
    assert records[0].spec_ref == _SPEC_REF


def test_sensitive_preserved_baseline_missing_and_copy_ok_is_clean(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A conformant copy is not turned into a finding by the missing baseline."""
    monkeypatch.setattr(tookan, "gen_aes_key_or_xfail", lambda *_a, **_k: 805)
    reads = iter([{}, {CKA_SENSITIVE: True}])
    monkeypatch.setattr(tookan, "read_attributes", lambda *_a, **_k: next(reads))
    monkeypatch.setattr(tookan, "copy_object", lambda *_a, **_k: 806)
    destroyed: list[int] = []
    monkeypatch.setattr(tookan, "destroy_quietly", lambda _raw, _sh, h: destroyed.append(h))

    _expect_completion(
        lambda: tookan.TestSensitivePreservation().test_sensitive_preserved_on_copy(_session())
    )

    assert destroyed == [806, 805]
    assert [r.reason for r in C.get_records()] == ["not_operational"]


def test_wrap_extraction_missing_claim_readback_stays_a_hard_policy_finding(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Tookan wrap+decrypt extraction stays CRITICAL when the claim readback is absent.

    ``gen_aes_key`` ACCEPTED the ``CKA_EXTRACTABLE=False`` / ``CKA_SENSITIVE=True``
    template; that acceptance is the claim.  Recovering >= 16 bytes of the
    protected key must not be downgraded because one attribute was unreadable.
    """
    handles = iter([841, 842])
    monkeypatch.setattr(tookan, "gen_aes_key", lambda *_a, **_k: next(handles))
    monkeypatch.setattr(tookan, "wrap_key", lambda *_a, **_k: b"wrapped-blob")
    monkeypatch.setattr(tookan, "decrypt_single", lambda *_a, **_k: b"0123456789abcdef")
    monkeypatch.setattr(tookan, "read_attributes", lambda *_a, **_k: {})
    destroyed: list[int] = []
    monkeypatch.setattr(tookan, "destroy_quietly", lambda _raw, _sh, h: destroyed.append(h))

    session = _session(has_mechanism=lambda _n: True)
    _expect_hard_fail(
        lambda: tookan.TestWrapExtraction().test_wrap_decrypt_extraction_attempt(session)
    )

    assert destroyed == [841, 842]
    records = C.get_records()
    assert [r.reason for r in records] == ["not_operational", "self_contradiction"]
    assert records[0].kind == "policy"
    assert records[0].operation == "C_GetAttributeValue"
    assert records[0].mechanism is None
    assert records[0].spec_ref == _SPEC_REF
    assert records[1].kind == "policy"


def test_wrap_extraction_observed_extractable_true_is_an_honest_deviation(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """An OBSERVED CKA_EXTRACTABLE=True is a real non-claim: xfail, not a hard fail."""
    handles = iter([843, 844])
    monkeypatch.setattr(tookan, "gen_aes_key", lambda *_a, **_k: next(handles))
    monkeypatch.setattr(tookan, "wrap_key", lambda *_a, **_k: b"wrapped-blob")
    monkeypatch.setattr(tookan, "decrypt_single", lambda *_a, **_k: b"0123456789abcdef")
    monkeypatch.setattr(tookan, "read_attributes", lambda *_a, **_k: {CKA_EXTRACTABLE: True})
    destroyed: list[int] = []
    monkeypatch.setattr(tookan, "destroy_quietly", lambda _raw, _sh, h: destroyed.append(h))

    session = _session(has_mechanism=lambda _n: True)
    with pytest.raises(pytest.xfail.Exception):
        tookan.TestWrapExtraction().test_wrap_decrypt_extraction_attempt(session)

    assert destroyed == [843, 844]
    assert [r.reason for r in C.get_records()] == ["honest_deviation"]


def test_sensitive_preserved_post_copy_missing_cleans_up_both_handles(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A missing post-copy CKA_SENSITIVE readback records and both handles clean up."""
    monkeypatch.setattr(tookan, "gen_aes_key_or_xfail", lambda *_a, **_k: 802)
    monkeypatch.setattr(tookan, "copy_object", lambda *_a, **_k: 803)
    reads = iter([{CKA_SENSITIVE: True}, {}])
    monkeypatch.setattr(tookan, "read_attributes", lambda *_a, **_k: next(reads))
    destroyed: list[int] = []
    monkeypatch.setattr(tookan, "destroy_quietly", lambda _raw, _sh, h: destroyed.append(h))

    _expect_completion(
        lambda: tookan.TestSensitivePreservation().test_sensitive_preserved_on_copy(_session())
    )

    # Nested finally structure: copy handle destroyed before the source key.
    assert destroyed == [803, 802]
    records = C.get_records()
    assert [r.reason for r in records] == ["not_operational"]
    assert records[0].label == "CKA_SENSITIVE=True readback (post-copy)"


def test_extractable_escalation_on_copy_is_still_detected(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A genuine CKA_EXTRACTABLE False->True escalation on copy stays a hard fail."""
    monkeypatch.setattr(tookan, "gen_aes_key_or_xfail", lambda *_a, **_k: 811)
    monkeypatch.setattr(tookan, "copy_object", lambda *_a, **_k: 812)
    reads = iter([{CKA_EXTRACTABLE: False}, {CKA_EXTRACTABLE: True}])
    monkeypatch.setattr(tookan, "read_attributes", lambda *_a, **_k: next(reads))
    destroyed: list[int] = []
    monkeypatch.setattr(tookan, "destroy_quietly", lambda _raw, _sh, h: destroyed.append(h))

    _expect_hard_fail(
        lambda: tookan.TestSensitivePreservation().test_extractable_cannot_escalate_on_copy(
            _session()
        )
    )

    assert destroyed == [812, 811]
    records = C.get_records()
    assert len(records) == 1
    assert records[0].reason == "self_contradiction"
    assert records[0].kind == "policy"


def _patch_cbc_oracle(
    monkeypatch: pytest.MonkeyPatch,
    tgt_attrs: dict[Any, Any],
    recovered: bytes,
    destroyed: list[int],
) -> Any:
    def encrypt(*args: Any, **_kwargs: Any) -> bytes:
        return tookan.aes_cbc_encrypt(b"k" * 16, b"\x3c" * 16, args[4])

    handles = iter([821, 822])
    monkeypatch.setattr(tookan, "gen_aes_key", lambda *_a, **_k: next(handles))
    monkeypatch.setattr(tookan, "read_attributes", lambda *_a, **_k: tgt_attrs)
    monkeypatch.setattr(tookan, "encrypt_single", encrypt)
    monkeypatch.setattr(tookan, "wrap_key", lambda *_a, **_k: b"w" * 32)
    monkeypatch.setattr(tookan, "decrypt_single", lambda *_a, **_k: recovered)
    monkeypatch.setattr(tookan, "destroy_quietly", lambda _raw, _sh, h: destroyed.append(h))
    return _session(has_mechanism=lambda _n: True)


def test_cbc_oracle_missing_claim_readback_still_runs_the_oracle(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """An absent CKA_EXTRACTABLE must not xfail the CBC extraction oracle away.

    ``absent`` is not ``observed CKA_EXTRACTABLE=True``: the module accepted the
    non-extractable template, so the oracle remains applicable and a verified
    end-to-end extraction is still reported.  The old code xfailed here with a
    label asserting the module "did not honor CKA_EXTRACTABLE=False" -- a claim
    that was never observed.
    """
    destroyed: list[int] = []
    session = _patch_cbc_oracle(monkeypatch, {}, b"k" * 32, destroyed)

    _expect_hard_fail(
        lambda: tookan.TestWrapExtraction().test_cbc_wrap_then_decrypt_extraction_oracle(session)
    )

    records = C.get_records()
    assert [r.reason for r in records] == ["not_operational", "self_contradiction"]
    assert records[0].label == ("type-confusion wrap target CKA_EXTRACTABLE claim-check readback")
    assert records[0].kind == "policy"
    assert records[0].operation == "C_GetAttributeValue"
    assert records[0].mechanism is None
    assert records[0].spec_ref == _SPEC_REF
    assert records[1].kind == "policy"
    assert destroyed == [822, 821]


def test_cbc_oracle_observed_extractable_true_is_not_applicable(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """An OBSERVED CKA_EXTRACTABLE=True genuinely makes the oracle inapplicable."""
    destroyed: list[int] = []
    session = _patch_cbc_oracle(monkeypatch, {CKA_EXTRACTABLE: True}, b"k" * 32, destroyed)

    with pytest.raises(pytest.xfail.Exception):
        tookan.TestWrapExtraction().test_cbc_wrap_then_decrypt_extraction_oracle(session)

    records = C.get_records()
    assert [r.reason for r in records] == ["honest_deviation"]
    assert "did not honor" in records[0].label
    assert destroyed == [822, 821]


def test_unbound_unwrap_partial_readback_records_each_omission_once(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """One omission per attribute, one record per attribute.

    The result honors CKA_SENSITIVE=False and omits both CKA_EXTRACTABLE and
    CKA_VALUE, so exactly two records are expected -- one per distinct
    omitted attribute: neither the "protection readback" classify nor the
    "did not honor output template" classify may re-report either omission,
    and the CKA_VALUE readback (a different attribute from the sibling
    CKA_SENSITIVE/CKA_EXTRACTABLE calls) is recorded in its own right.
    """
    destroyed: list[int] = []
    session = _patch_unbound_unwrap(
        monkeypatch,
        {CKA_SENSITIVE: True, CKA_EXTRACTABLE: True},
        {CKA_SENSITIVE: False},  # CKA_EXTRACTABLE and CKA_VALUE both omitted
        destroyed,
    )

    _expect_completion(
        lambda: cve.TestTookanUnwrapAttrs().test_unwrapped_key_cannot_unset_sensitive(session)
    )

    assert destroyed == [713, 711, 712]
    records = C.get_records()
    assert [r.reason for r in records] == ["not_operational", "honest_deviation"]
    assert records[0].label == "Tookan unbound unwrap result CKA_EXTRACTABLE readback"
    assert records[1].label == "Tookan unbound unwrap result CKA_VALUE readback"
    assert records[1].actual_ckr is None


def test_unbound_unwrap_observed_template_deviation_is_still_recorded(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """An OBSERVED half that deviates is still reported when the sibling is absent."""
    destroyed: list[int] = []
    session = _patch_unbound_unwrap(
        monkeypatch,
        {CKA_SENSITIVE: True, CKA_EXTRACTABLE: True},
        {CKA_EXTRACTABLE: False},  # requested True -> observed deviation; CKA_VALUE omitted
        destroyed,
    )

    with pytest.raises(pytest.xfail.Exception):
        cve.TestTookanUnwrapAttrs().test_unwrapped_key_cannot_unset_sensitive(session)

    records = C.get_records()
    assert [r.reason for r in records] == [
        "not_operational",
        "honest_deviation",
        "honest_deviation",
    ]
    assert records[0].label == "Tookan unbound unwrap result CKA_SENSITIVE readback"
    assert records[1].label == "Tookan unbound unwrap result CKA_VALUE readback"
    assert records[2].label == "Tookan unbound unwrap result did not honor output template"


_CONFUSION_LABEL = "Tookan: unwrap AES-KW blob as CKK_DES3 must be refused"

# CKR classes for the invalid-leg rejection contract: exact LEN_RANGE is the
# canonical pass, 0x80000001 is vendor-defined (XFAIL), 0x12345678 is undefined
# (HIGH metadata FAIL).
_VENDOR_CKR = 0x80000001
_UNDEFINED_CKR = 0x12345678

# 24-byte key material with valid DES odd parity in every byte (0x01 has one
# set bit); b"\\x00" * 24 is the parity-violating counterpart (zero set bits).
_PARITY_OK_MATERIAL = b"\x01" * 24
_PARITY_BAD_MATERIAL = b"\x00" * 24

_FORBIDDEN_BLOB_WORDS = ("forg", "tamper", "integrit", "protected")


def _assert_authentic_blob_wording(records: list[C.Classification]) -> None:
    """No forgery/tamper/integrity/protected-boundary claims for the authentic blob.

    The wrapped AES-128 source key is genuine and untampered, so no record may
    describe it with forgery, tampering, integrity, or protected-boundary
    language -- the finding is a type/length contract violation, proven usable
    only when type, length, and a DES3 operation all check out.
    """
    for rec in records:
        text = f"{rec.label} {rec.summary or ''}".lower()
        for word in _FORBIDDEN_BLOB_WORDS:
            assert word not in text, f"forbidden {word!r} in {rec.label!r}: {rec.summary!r}"


def _patch_type_confusion(
    monkeypatch: pytest.MonkeyPatch,
    reads: list[dict[Any, Any]],
    invalid_leg: Any,
    destroyed: list[int],
    *,
    des3_advertised: bool = True,
    encrypt_outcome: bytes | BaseException = b"\xc1" * 8,
    decrypt_outcome: bytes | BaseException | None = None,
    spy: dict[str, Any] | None = None,
) -> Any:
    """Drive the Tookan §3.2 key-type-confusion probe end to end.

    ``invalid_leg`` is either an exception to raise from the CKK_DES3 unwrap
    (a refusal) or an object handle to return (type confusion ACCEPTED).
    ``decrypt_outcome=None`` echoes the encrypt plaintext (roundtrip match).
    ``spy`` collects the DES3 unwrap ``attrs`` template plus the
    ``encrypt_calls``/``decrypt_calls`` payloads.
    """
    if spy is None:
        spy = {}
    spy.setdefault("encrypt_calls", [])
    spy.setdefault("decrypt_calls", [])
    handles = iter([901, 902])
    read_iter = iter(reads)
    monkeypatch.setattr(tookan, "gen_aes_key", lambda *_a, **_k: next(handles))
    monkeypatch.setattr(tookan, "read_attributes", lambda *_a, **_k: next(read_iter))
    monkeypatch.setattr(tookan, "wrap_key", lambda *_a, **_k: b"wrapped-blob")
    monkeypatch.setattr(tookan, "unwrap_key_for_mechanism_roundtrip", lambda *_a, **_k: 903)

    def _unwrap(*args: Any, **kwargs: Any) -> int:
        template = kwargs.get("attrs")
        if template is None and len(args) > 5:
            template = args[5]
        spy["unwrap_attrs"] = dict(template or {})
        if isinstance(invalid_leg, BaseException):
            raise invalid_leg
        return int(invalid_leg)

    monkeypatch.setattr(tookan, "unwrap_key", _unwrap)

    seen_plaintext: list[bytes] = []

    def _encrypt(_raw: Any, _sh: int, _key: int, _mech: Any, data: bytes, **_k: Any) -> bytes:
        spy["encrypt_calls"].append(data)
        seen_plaintext.append(data)
        if isinstance(encrypt_outcome, BaseException):
            raise encrypt_outcome
        return encrypt_outcome

    def _decrypt(_raw: Any, _sh: int, _key: int, _mech: Any, data: bytes, **_k: Any) -> bytes:
        spy["decrypt_calls"].append(data)
        if isinstance(decrypt_outcome, BaseException):
            raise decrypt_outcome
        if decrypt_outcome is not None:
            return decrypt_outcome
        return seen_plaintext[-1] if seen_plaintext else b""

    monkeypatch.setattr(tookan, "encrypt_single", _encrypt)
    monkeypatch.setattr(tookan, "decrypt_single", _decrypt)
    monkeypatch.setattr(tookan, "destroy_quietly", lambda _raw, _sh, h: destroyed.append(h))

    def _has_mechanism(name: str) -> bool:
        if name == "DES3_ECB":
            return des3_advertised
        return True

    return _session(has_mechanism=_has_mechanism)


def test_type_confusion_missing_value_readback_does_not_manufacture_a_crypto_break(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A module that merely omits CKA_VALUE and REFUSES the confusion is conformant.

    Regression for the reproduced defect: normalising MISSING_ATTRIBUTE to None
    made ``valid_accepted`` False, and the old discrimination classifier reported
    ``reason=accepted_invalid kind=crypto`` (CRITICAL) against a provider that
    did the right thing.
    """
    destroyed: list[int] = []
    session = _patch_type_confusion(
        monkeypatch,
        [{}, {}],  # both CKA_VALUE readbacks omitted
        CkrAssertionError("refused", int(CKR_WRAPPED_KEY_LEN_RANGE)),
        destroyed,
    )

    _expect_completion(
        lambda: tookan.TestKeyTypeConfusionOnUnwrap().test_unwrap_aes_as_des3_rejected(
            session, None
        )
    )

    assert destroyed == [903, 901, 902]
    records = C.get_records()
    # Exactly the two readback observations -- no invented crypto break.
    assert [r.reason for r in records] == ["not_operational", "not_operational"]
    assert [r.kind for r in records] == ["metadata", "metadata"]
    assert [r.outcome for r in records] == ["xfail", "xfail"]
    for rec in records:
        assert rec.operation == "C_GetAttributeValue"
        assert rec.mechanism is None
        assert rec.spec_ref == _SPEC_REF
    _assert_authentic_blob_wording(records)


def test_type_confusion_missing_value_readback_still_reports_an_accepted_confusion(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A missing readback must not SUPPRESS the independently observable break.

    A returned handle is an ``accepted_invalid`` type/length contract finding
    (metadata/HIGH) -- never a CRITICAL crypto break from the handle alone, and
    never described with forgery language for the authentic blob.  Usability is
    unproven here (no attributes readable, DES3 use refused), so the wording
    stays at the base contract level.
    """
    destroyed: list[int] = []
    session = _patch_type_confusion(
        monkeypatch,
        [{}, {}, {}],  # valid-leg readbacks AND the confused-handle readback omitted
        904,
        destroyed,
        encrypt_outcome=CkrAssertionError("refused", int(CKR_KEY_FUNCTION_NOT_PERMITTED)),
    )

    _expect_hard_fail(
        lambda: tookan.TestKeyTypeConfusionOnUnwrap().test_unwrap_aes_as_des3_rejected(
            session, None
        )
    )

    assert destroyed == [903, 904, 901, 902]
    records = C.get_records()
    assert [r.reason for r in records] == [
        "not_operational",  # target CKA_VALUE
        "not_operational",  # valid-leg CKA_VALUE
        "not_operational",  # confused CKA_KEY_TYPE
        "not_operational",  # confused CKA_VALUE_LEN
        "not_operational",  # confused CKA_VALUE
        "not_operational",  # DES3 usability refused
        "accepted_invalid",  # the type/length contract finding
    ]
    assert records[5].actual_ckr == "CKR_KEY_FUNCTION_NOT_PERMITTED"
    assert records[6].kind == "metadata"
    assert records[6].severity == "HIGH"
    assert records[6].label == _CONFUSION_LABEL
    assert "usable" not in (records[6].summary or "").lower()
    _assert_authentic_blob_wording(records)


def test_type_confusion_oracle_intact_when_both_readbacks_are_present(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """With both readbacks present, a canonical refusal is a clean pass: no records."""
    destroyed: list[int] = []
    material = {CKA_VALUE: b"\x11" * 16}
    session = _patch_type_confusion(
        monkeypatch,
        [dict(material), dict(material)],
        CkrAssertionError("refused", int(CKR_WRAPPED_KEY_LEN_RANGE)),
        destroyed,
    )

    _expect_completion(
        lambda: tookan.TestKeyTypeConfusionOnUnwrap().test_unwrap_aes_as_des3_rejected(
            session, None
        )
    )

    assert destroyed == [903, 901, 902]
    assert C.get_records() == []


def test_type_confusion_valid_leg_mismatch_is_still_a_critical_crypto_break(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The genuine valid-leg oracle is untouched on an observable provider.

    Both CKA_VALUE readbacks are present but the valid leg returned the WRONG
    material: that is a real crypto break and must still fail CRITICAL -- with
    authentic-blob wording (no tampering language for the genuine source key).
    """
    destroyed: list[int] = []
    session = _patch_type_confusion(
        monkeypatch,
        [{CKA_VALUE: b"\x11" * 16}, {CKA_VALUE: b"\x22" * 16}],
        CkrAssertionError("refused", int(CKR_GENERAL_ERROR)),
        destroyed,
    )

    _expect_hard_fail(
        lambda: tookan.TestKeyTypeConfusionOnUnwrap().test_unwrap_aes_as_des3_rejected(
            session, None
        )
    )

    assert destroyed == [903, 901, 902]
    records = C.get_records()
    assert [r.reason for r in records] == ["accepted_invalid"]
    assert records[0].kind == "crypto"
    assert records[0].severity == "CRITICAL"
    assert "did not verify" in (records[0].summary or "")
    _assert_authentic_blob_wording(records)


def test_type_confusion_requests_encrypt_decrypt_on_des3_unwrap(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The CKK_DES3 unwrap asks for CKA_ENCRYPT/CKA_DECRYPT so use is provable."""
    destroyed: list[int] = []
    spy: dict[str, Any] = {}
    material = {CKA_VALUE: b"\x11" * 16}
    session = _patch_type_confusion(
        monkeypatch,
        [dict(material), dict(material)],
        CkrAssertionError("refused", int(CKR_WRAPPED_KEY_LEN_RANGE)),
        destroyed,
        spy=spy,
    )

    _expect_completion(
        lambda: tookan.TestKeyTypeConfusionOnUnwrap().test_unwrap_aes_as_des3_rejected(
            session, None
        )
    )

    template = spy["unwrap_attrs"]
    assert template[CKA_KEY_TYPE] == CKK_DES3
    assert template[CKA_ENCRYPT] is True
    assert template[CKA_DECRYPT] is True


def test_type_confusion_alternative_defined_rejection_xfails(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A clean defined rejection other than LEN_RANGE is XFAIL, not a pass."""
    destroyed: list[int] = []
    material = {CKA_VALUE: b"\x11" * 16}
    session = _patch_type_confusion(
        monkeypatch,
        [dict(material), dict(material)],
        CkrAssertionError("refused", int(CKR_GENERAL_ERROR)),
        destroyed,
    )

    with pytest.raises(pytest.xfail.Exception):
        tookan.TestKeyTypeConfusionOnUnwrap().test_unwrap_aes_as_des3_rejected(session, None)

    assert destroyed == [903, 901, 902]
    records = C.get_records()
    assert [r.reason for r in records] == ["nonspec_reject"]
    assert records[0].outcome == "xfail"
    assert records[0].actual_ckr == "CKR_GENERAL_ERROR"
    assert records[0].expected_ckr == ["CKR_WRAPPED_KEY_LEN_RANGE"]
    assert records[0].label == _CONFUSION_LABEL
    _assert_authentic_blob_wording(records)


def test_type_confusion_vendor_rejection_xfails(monkeypatch: pytest.MonkeyPatch) -> None:
    """A vendor-defined rejection is XFAIL evidence, not a pass or a crash."""
    destroyed: list[int] = []
    material = {CKA_VALUE: b"\x11" * 16}
    session = _patch_type_confusion(
        monkeypatch,
        [dict(material), dict(material)],
        CkrAssertionError("refused", _VENDOR_CKR),
        destroyed,
    )

    with pytest.raises(pytest.xfail.Exception):
        tookan.TestKeyTypeConfusionOnUnwrap().test_unwrap_aes_as_des3_rejected(session, None)

    assert destroyed == [903, 901, 902]
    records = C.get_records()
    assert [r.reason for r in records] == ["nonspec_reject"]
    assert records[0].outcome == "xfail"
    assert records[0].actual_ckr == "0x80000001"
    _assert_authentic_blob_wording(records)


def test_type_confusion_undefined_rv_fails_high_metadata(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """An undefined CK_RV on the invalid leg is a HIGH metadata FAIL."""
    destroyed: list[int] = []
    material = {CKA_VALUE: b"\x11" * 16}
    session = _patch_type_confusion(
        monkeypatch,
        [dict(material), dict(material)],
        CkrAssertionError("refused", _UNDEFINED_CKR),
        destroyed,
    )

    _expect_hard_fail(
        lambda: tookan.TestKeyTypeConfusionOnUnwrap().test_unwrap_aes_as_des3_rejected(
            session, None
        )
    )

    assert destroyed == [903, 901, 902]
    records = C.get_records()
    assert [r.reason for r in records] == ["self_contradiction"]
    assert records[0].kind == "metadata"
    assert records[0].severity == "HIGH"
    assert records[0].actual_ckr == "0x12345678"
    _assert_authentic_blob_wording(records)


def test_type_confusion_proven_usable_des3_is_accepted_invalid_metadata_high(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Type + 24-byte length + DES3 roundtrip proven: usable-confusion wording.

    The only case that may be described as a usable CKK_DES3 type confusion is
    the fully proven triple: CKA_KEY_TYPE reads back CKK_DES3, the length is 24
    bytes, and a block-aligned CKM_DES3_ECB encrypt/decrypt roundtrip matches.
    The verdict stays ``accepted_invalid``/metadata/HIGH (a type/length contract
    finding); the handle alone never earns CRITICAL crypto severity.
    """
    destroyed: list[int] = []
    spy: dict[str, Any] = {}
    material = {CKA_VALUE: b"\x11" * 16}
    confused = {
        CKA_KEY_TYPE: CKK_DES3,
        CKA_VALUE_LEN: 24,
        CKA_VALUE: _PARITY_OK_MATERIAL,
    }
    session = _patch_type_confusion(
        monkeypatch,
        [dict(material), dict(material), dict(confused)],
        904,
        destroyed,
        spy=spy,
    )

    _expect_hard_fail(
        lambda: tookan.TestKeyTypeConfusionOnUnwrap().test_unwrap_aes_as_des3_rejected(
            session, None
        )
    )

    # The usability probe ran a block-aligned roundtrip before the verdict.
    assert len(spy["encrypt_calls"]) == 1
    assert len(spy["encrypt_calls"][0]) % 8 == 0
    assert len(spy["decrypt_calls"]) == 1
    # Cleanup order: valid leg, confused handle, then wrap/target keys.
    assert destroyed == [903, 904, 901, 902]
    records = C.get_records()
    assert [r.reason for r in records] == ["accepted_invalid"]
    assert records[0].kind == "metadata"
    assert records[0].severity == "HIGH"
    assert records[0].label == _CONFUSION_LABEL
    assert "usable CKK_DES3 type confusion" in (records[0].summary or "")
    _assert_authentic_blob_wording(records)


def test_type_confusion_contradictory_attributes_use_base_wording(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A handle reporting CKK_AES/16 bytes is still a finding, but not "usable".

    The module accepted the CKK_DES3 unwrap yet the object reads back as a
    16-byte CKK_AES key: the type/length contract finding stands (the unwrap
    must have been refused), but neither DES3 type nor 24-byte length is proven,
    so the wording must not claim a usable DES3 representation.
    """
    destroyed: list[int] = []
    spy: dict[str, Any] = {}
    material = {CKA_VALUE: b"\x11" * 16}
    confused = {
        CKA_KEY_TYPE: CKK_AES,
        CKA_VALUE_LEN: 16,
        CKA_VALUE: b"\x11" * 16,
    }
    session = _patch_type_confusion(
        monkeypatch,
        [dict(material), dict(material), dict(confused)],
        904,
        destroyed,
        des3_advertised=False,
        spy=spy,
    )

    _expect_hard_fail(
        lambda: tookan.TestKeyTypeConfusionOnUnwrap().test_unwrap_aes_as_des3_rejected(
            session, None
        )
    )

    # CKM_DES3_ECB unadvertised: no DES3 operation was attempted.
    assert spy["encrypt_calls"] == []
    assert spy["decrypt_calls"] == []
    assert destroyed == [903, 904, 901, 902]
    records = C.get_records()
    assert [r.reason for r in records] == ["accepted_invalid"]
    assert records[0].kind == "metadata"
    assert records[0].severity == "HIGH"
    summary = records[0].summary or ""
    assert "usable" not in summary.lower()
    assert "CKK_AES" in summary
    assert "16" in summary
    _assert_authentic_blob_wording(records)


def test_type_confusion_unreadable_material_with_proven_triple_escalates(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Unreadable CKA_VALUE still escalates when type, length, and use prove out.

    The 24-byte length is proven by CKA_VALUE_LEN and the DES3 operation by the
    roundtrip; the missing CKA_VALUE only disables the parity observation, which
    is recorded as its own unavailable readback. The usable summary qualifies
    the parity clause as unobserved rather than claiming proven odd parity.
    """
    destroyed: list[int] = []
    material = {CKA_VALUE: b"\x11" * 16}
    confused = {CKA_KEY_TYPE: CKK_DES3, CKA_VALUE_LEN: 24}  # CKA_VALUE omitted
    session = _patch_type_confusion(
        monkeypatch,
        [dict(material), dict(material), dict(confused)],
        904,
        destroyed,
    )

    _expect_hard_fail(
        lambda: tookan.TestKeyTypeConfusionOnUnwrap().test_unwrap_aes_as_des3_rejected(
            session, None
        )
    )

    assert destroyed == [903, 904, 901, 902]
    records = C.get_records()
    assert [r.reason for r in records] == ["not_operational", "accepted_invalid"]
    assert records[0].operation == "C_GetAttributeValue"
    assert records[1].kind == "metadata"
    assert records[1].severity == "HIGH"
    summary = records[1].summary or ""
    assert "usable CKK_DES3 type confusion" in summary
    assert "parity unobserved" in summary
    assert "CKA_VALUE unreadable" in summary
    assert "DES3 odd parity" not in summary
    _assert_authentic_blob_wording(records)


def test_type_confusion_refused_des3_use_keeps_exact_xfail_evidence(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Clean refusal of the DES3 leg is exact XFAIL evidence, not usability.

    The encrypt half succeeds but decrypt refuses with a clean CKR: the refusal
    (with its exact CKR) survives as a nonterminal record, the contract finding
    still raises as the strongest outcome, and the wording stays base level --
    usability is never inferred from the handle.
    """
    destroyed: list[int] = []
    material = {CKA_VALUE: b"\x11" * 16}
    confused = {
        CKA_KEY_TYPE: CKK_DES3,
        CKA_VALUE_LEN: 24,
        CKA_VALUE: _PARITY_OK_MATERIAL,
    }
    session = _patch_type_confusion(
        monkeypatch,
        [dict(material), dict(material), dict(confused)],
        904,
        destroyed,
        decrypt_outcome=CkrAssertionError("refused", int(CKR_DATA_LEN_RANGE)),
    )

    _expect_hard_fail(
        lambda: tookan.TestKeyTypeConfusionOnUnwrap().test_unwrap_aes_as_des3_rejected(
            session, None
        )
    )

    assert destroyed == [903, 904, 901, 902]
    records = C.get_records()
    assert [r.reason for r in records] == ["not_operational", "accepted_invalid"]
    assert records[0].outcome == "xfail"
    assert records[0].operation == "C_Decrypt"
    assert records[0].mechanism == "CKM_DES3_ECB"
    assert records[0].actual_ckr == "CKR_DATA_LEN_RANGE"
    assert records[1].kind == "metadata"
    assert "usable" not in (records[1].summary or "").lower()
    _assert_authentic_blob_wording(records)


def test_type_confusion_undefined_usability_rv_fails_high_metadata(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """An undefined CK_RV on the DES3 usability leg is a HIGH metadata FAIL.

    The encrypt half refuses with an undefined CK_RV: unlike a clean defined
    refusal (exact not_operational XFAIL evidence), a value outside the CK_RV
    enum is a return-value-contract violation and must stay FAIL -- recorded
    nonterminally in place, before the accepted-invalid contract finding.
    """
    destroyed: list[int] = []
    material = {CKA_VALUE: b"\x11" * 16}
    confused = {
        CKA_KEY_TYPE: CKK_DES3,
        CKA_VALUE_LEN: 24,
        CKA_VALUE: _PARITY_OK_MATERIAL,
    }
    session = _patch_type_confusion(
        monkeypatch,
        [dict(material), dict(material), dict(confused)],
        904,
        destroyed,
        encrypt_outcome=CkrAssertionError("refused", _UNDEFINED_CKR),
    )

    _expect_hard_fail(
        lambda: tookan.TestKeyTypeConfusionOnUnwrap().test_unwrap_aes_as_des3_rejected(
            session, None
        )
    )

    assert destroyed == [903, 904, 901, 902]
    records = C.get_records()
    assert [r.reason for r in records] == ["self_contradiction", "accepted_invalid"]
    assert records[0].outcome == "fail"
    assert records[0].kind == "metadata"
    assert records[0].severity == "HIGH"
    assert records[0].operation == "C_Encrypt"
    assert records[0].mechanism == "CKM_DES3_ECB"
    assert records[0].actual_ckr == "0x12345678"
    assert "undefined CK_RV" in (records[0].summary or "")
    assert records[1].kind == "metadata"
    assert "usable" not in (records[1].summary or "").lower()
    _assert_authentic_blob_wording(records)


def test_type_confusion_wrong_roundtrip_is_critical_crypto(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """CKR_OK on both DES3 halves with mismatched bytes is crypto wrong_result.

    The wrong roundtrip is recorded alongside the type/length contract finding
    and raises as the strongest (CRITICAL) outcome.
    """
    destroyed: list[int] = []
    material = {CKA_VALUE: b"\x11" * 16}
    confused = {
        CKA_KEY_TYPE: CKK_DES3,
        CKA_VALUE_LEN: 24,
        CKA_VALUE: _PARITY_OK_MATERIAL,
    }
    session = _patch_type_confusion(
        monkeypatch,
        [dict(material), dict(material), dict(confused)],
        904,
        destroyed,
        decrypt_outcome=b"\x77" * 8,  # CKR_OK but the wrong bytes
    )

    try:
        tookan.TestKeyTypeConfusionOnUnwrap().test_unwrap_aes_as_des3_rejected(session, None)
    except pytest.fail.Exception as exc:
        raised = getattr(exc, "_pkcs11_check_classification", None)
    else:  # pragma: no cover - mutation guard
        pytest.fail("expected a hard fail, but the probe completed")

    assert destroyed == [903, 904, 901, 902]
    records = C.get_records()
    assert [r.reason for r in records] == ["wrong_result", "accepted_invalid"]
    assert records[0].kind == "crypto"
    assert records[0].severity == "CRITICAL"
    assert records[0].operation == "C_Decrypt"
    assert records[0].mechanism == "CKM_DES3_ECB"
    assert raised is records[0]
    assert records[1].kind == "metadata"
    _assert_authentic_blob_wording(records)


def test_type_confusion_bad_parity_blocks_usable_escalation(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Material without DES odd parity is not described as a DES3 representation.

    Type, length, and the DES3 roundtrip check out, but the readable 24 bytes
    lack odd parity -- so the finding stays at base wording and the parity
    observation is evidenced in the record.
    """
    destroyed: list[int] = []
    material = {CKA_VALUE: b"\x11" * 16}
    confused = {
        CKA_KEY_TYPE: CKK_DES3,
        CKA_VALUE_LEN: 24,
        CKA_VALUE: _PARITY_BAD_MATERIAL,
    }
    session = _patch_type_confusion(
        monkeypatch,
        [dict(material), dict(material), dict(confused)],
        904,
        destroyed,
    )

    _expect_hard_fail(
        lambda: tookan.TestKeyTypeConfusionOnUnwrap().test_unwrap_aes_as_des3_rejected(
            session, None
        )
    )

    assert destroyed == [903, 904, 901, 902]
    records = C.get_records()
    assert [r.reason for r in records] == ["accepted_invalid"]
    assert records[0].kind == "metadata"
    summary = records[0].summary or ""
    assert "usable" not in summary.lower()
    assert "parity" in summary.lower()
    _assert_authentic_blob_wording(records)


def test_type_confusion_valid_mismatch_survives_success_path_observations(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Nonterminal recording: a wrong valid leg still fails after full observation.

    The valid AES leg returned the wrong material AND the DES3 confusion was
    accepted with a proven triple: both findings are recorded, the DES3
    usability probe still ran, the confused handle was still destroyed, and the
    valid-leg CRITICAL raises as the strongest outcome.
    """
    destroyed: list[int] = []
    spy: dict[str, Any] = {}
    confused = {
        CKA_KEY_TYPE: CKK_DES3,
        CKA_VALUE_LEN: 24,
        CKA_VALUE: _PARITY_OK_MATERIAL,
    }
    session = _patch_type_confusion(
        monkeypatch,
        [{CKA_VALUE: b"\x11" * 16}, {CKA_VALUE: b"\x22" * 16}, dict(confused)],
        904,
        destroyed,
        spy=spy,
    )

    try:
        tookan.TestKeyTypeConfusionOnUnwrap().test_unwrap_aes_as_des3_rejected(session, None)
    except pytest.fail.Exception as exc:
        raised = getattr(exc, "_pkcs11_check_classification", None)
    else:  # pragma: no cover - mutation guard
        pytest.fail("expected a hard fail, but the probe completed")

    # All observations ran before the strongest outcome raised.
    assert len(spy["encrypt_calls"]) == 1
    assert len(spy["decrypt_calls"]) == 1
    assert destroyed == [903, 904, 901, 902]
    records = C.get_records()
    assert [r.reason for r in records] == ["accepted_invalid", "accepted_invalid"]
    assert records[0].kind == "crypto"
    assert records[0].severity == "CRITICAL"
    assert "did not verify" in (records[0].summary or "")
    assert raised is records[0]
    assert records[1].kind == "metadata"
    assert "usable CKK_DES3 type confusion" in (records[1].summary or "")
    _assert_authentic_blob_wording(records)


# ---------------------------------------------------------------------------
# test_unwrap_reimport.py
# ---------------------------------------------------------------------------


def test_default_strip_missing_extractable_does_not_mask_value_exposure(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A proven CKA_SENSITIVE=True + readable CKA_VALUE violation is not masked."""
    monkeypatch.setattr(reimport, "gen_aes_key", lambda *_a, **_k: 901)
    monkeypatch.setattr(reimport, "gen_aes_key_or_xfail", lambda *_a, **_k: 902)
    monkeypatch.setattr(reimport, "wrap_key", lambda *_a, **_k: b"wrapped")
    monkeypatch.setattr(reimport, "unwrap_key", lambda *_a, **_k: 903)
    # CKA_EXTRACTABLE omitted; CKA_SENSITIVE=True and CKA_VALUE readable prove
    # the violation independently of the omitted attribute.
    monkeypatch.setattr(
        reimport,
        "read_attributes",
        lambda *_a, **_k: {CKA_SENSITIVE: True, CKA_VALUE: b"leaked-material"},
    )
    destroyed: list[int] = []
    monkeypatch.setattr(reimport, "destroy_quietly", lambda _raw, _sh, h: destroyed.append(h))

    session = _session(has_mechanism=lambda _n: True)
    _expect_hard_fail(
        lambda: reimport.TestDefaultStripIsPermitted().test_default_strip_is_permitted(session)
    )

    assert destroyed == [903, 902, 901]
    records = C.get_records()
    # One record per observation: the omitted CKA_EXTRACTABLE is recorded once.
    assert [r.reason for r in records] == ["not_operational", "self_contradiction"]
    assert records[0].label == "Default-strip unwrap result CKA_EXTRACTABLE readback"
    assert records[0].kind == "policy"
    assert records[0].operation == "C_GetAttributeValue"
    assert records[0].mechanism is None
    assert records[0].spec_ref == _SPEC_REF
    assert records[1].kind == "policy"
    assert records[1].operation == "C_GetAttributeValue"
    assert "CKA_EXTRACTABLE=<unavailable>" in (records[1].summary or "")


def test_default_strip_partial_readback_records_each_omission_once(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """One omission per attribute, one record per attribute, for the
    default-strip result readback -- CKA_EXTRACTABLE and CKA_VALUE are
    different attributes, so each gets its own record.
    """
    monkeypatch.setattr(reimport, "gen_aes_key", lambda *_a, **_k: 911)
    monkeypatch.setattr(reimport, "gen_aes_key_or_xfail", lambda *_a, **_k: 912)
    monkeypatch.setattr(reimport, "wrap_key", lambda *_a, **_k: b"wrapped")
    monkeypatch.setattr(reimport, "unwrap_key", lambda *_a, **_k: 913)
    # CKA_SENSITIVE honors the template; CKA_EXTRACTABLE and CKA_VALUE both omitted.
    monkeypatch.setattr(reimport, "read_attributes", lambda *_a, **_k: {CKA_SENSITIVE: False})
    destroyed: list[int] = []
    monkeypatch.setattr(reimport, "destroy_quietly", lambda _raw, _sh, h: destroyed.append(h))

    session = _session(has_mechanism=lambda _n: True)
    _expect_completion(
        lambda: reimport.TestDefaultStripIsPermitted().test_default_strip_is_permitted(session)
    )

    assert destroyed == [913, 912, 911]
    records = C.get_records()
    assert [r.reason for r in records] == ["not_operational", "honest_deviation"]
    assert records[0].label == "Default-strip unwrap result CKA_EXTRACTABLE readback"
    assert records[1].label == "Default-strip unwrap result CKA_VALUE readback"
    assert records[1].actual_ckr is None


def test_default_strip_observed_template_deviation_is_still_recorded(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """An OBSERVED deviating half is still reported when the sibling is absent."""
    monkeypatch.setattr(reimport, "gen_aes_key", lambda *_a, **_k: 921)
    monkeypatch.setattr(reimport, "gen_aes_key_or_xfail", lambda *_a, **_k: 922)
    monkeypatch.setattr(reimport, "wrap_key", lambda *_a, **_k: b"wrapped")
    monkeypatch.setattr(reimport, "unwrap_key", lambda *_a, **_k: 923)
    monkeypatch.setattr(reimport, "read_attributes", lambda *_a, **_k: {CKA_EXTRACTABLE: False})
    monkeypatch.setattr(reimport, "destroy_quietly", lambda *_a, **_k: None)

    session = _session(has_mechanism=lambda _n: True)
    with pytest.raises(pytest.xfail.Exception):
        reimport.TestDefaultStripIsPermitted().test_default_strip_is_permitted(session)

    records = C.get_records()
    assert [r.reason for r in records] == [
        "not_operational",
        "honest_deviation",
        "honest_deviation",
    ]
    assert records[0].label == "Default-strip unwrap result CKA_SENSITIVE readback"
    assert records[1].label == "Default-strip unwrap result CKA_VALUE readback"
    assert records[2].label == "Default-strip unwrap result did not honor output template"


class _FakeGenerateKeyRaw:
    """Minimal ctypes-compatible ``C_GenerateKey`` double for the binding test."""

    def C_GenerateKey(  # noqa: N802 - PKCS#11 API naming
        self, _sh: int, _mech_ptr: Any, _tmpl_ptr: Any, _count: int, handle_ref: Any
    ) -> int:
        handle_ref._obj.value = 950
        return 0


def _patch_unwrap_template_binding(
    monkeypatch: pytest.MonkeyPatch, attrs: dict[Any, Any], destroyed: list[int]
) -> Any:
    monkeypatch.setattr(reimport, "_read_unwrap_template_claim", lambda *_a, **_k: None)
    monkeypatch.setattr(reimport, "gen_aes_key_or_xfail", lambda *_a, **_k: 951)
    monkeypatch.setattr(reimport, "wrap_key", lambda *_a, **_k: b"wrapped")
    monkeypatch.setattr(reimport, "unwrap_key", lambda *_a, **_k: 952)
    monkeypatch.setattr(reimport, "read_attributes", lambda *_a, **_k: attrs)
    monkeypatch.setattr(reimport, "destroy_quietly", lambda _raw, _sh, h: destroyed.append(h))
    return _session(raw=_FakeGenerateKeyRaw(), has_mechanism=lambda _n: True)


def test_unwrap_template_binding_missing_sensitive_records_exactly_once(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """One omission, one record: the binding oracle is disabled, not double-counted."""
    destroyed: list[int] = []
    session = _patch_unwrap_template_binding(monkeypatch, {}, destroyed)

    _expect_completion(
        lambda: reimport.TestUnwrapTemplateBinding().test_unwrap_template_binding_enforced(session)
    )

    assert destroyed == [952, 951, 950]
    records = C.get_records()
    assert [r.reason for r in records] == ["not_operational"]
    assert records[0].kind == "policy"
    assert records[0].label == "CKA_UNWRAP_TEMPLATE binding result CKA_SENSITIVE readback"
    assert records[0].operation == "C_GetAttributeValue"
    assert records[0].mechanism is None
    assert records[0].spec_ref == _SPEC_REF


def test_unwrap_template_binding_bypass_is_still_a_hard_policy_finding(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """CKA_SENSITIVE=False despite the binding stays a hard policy self-contradiction."""
    destroyed: list[int] = []
    session = _patch_unwrap_template_binding(monkeypatch, {CKA_SENSITIVE: False}, destroyed)

    _expect_hard_fail(
        lambda: reimport.TestUnwrapTemplateBinding().test_unwrap_template_binding_enforced(session)
    )

    assert destroyed == [952, 951, 950]
    records = C.get_records()
    assert [r.reason for r in records] == ["self_contradiction"]
    assert records[0].kind == "policy"


def test_unwrap_template_binding_malformed_sensitive_is_recorded(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A PRESENT-but-malformed CKA_SENSITIVE is still its own metadata record."""
    destroyed: list[int] = []
    session = _patch_unwrap_template_binding(monkeypatch, {CKA_SENSITIVE: b"\x00"}, destroyed)

    with pytest.raises(pytest.xfail.Exception):
        reimport.TestUnwrapTemplateBinding().test_unwrap_template_binding_enforced(session)

    records = C.get_records()
    assert [r.reason for r in records] == ["honest_deviation"]
    assert records[0].label == "CKA_UNWRAP_TEMPLATE sensitivity result malformed"
