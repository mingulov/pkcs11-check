"""Runtime classification meta-tests for test_sensitivity policy reclassification.

The sensitive-value-read tests were wired inverted: they xfailed the violation
(value readable) and were effectively never able to pass on honest protection
because read_attributes omits unavailable attributes rather than raising. The
policy claim/effect-check fixes both directions:

- the key reads back CKA_SENSITIVE=True (claimed) AND the protected value is
  readable (violated) -> fail (claimed then violated),
- the key does not read back CKA_SENSITIVE=True (not claimed) -> xfail,
- claimed and the value is omitted (not readable) -> pass.
"""

from __future__ import annotations

import ctypes
import json
from types import SimpleNamespace
from typing import Any

import pytest
from _pytest.outcomes import Failed, XFailed

from pkcs11_check import classification as C  # noqa: N812
from pkcs11_check.raw.rv import CkrAssertionError
from pkcs11_check.raw.types_std import (
    CK_UNAVAILABLE_INFORMATION,
    CKA_PRIVATE_EXPONENT,
    CKA_SENSITIVE,
    CKA_VALUE,
    CKR_ATTRIBUTE_SENSITIVE,
    CKR_ATTRIBUTE_TYPE_INVALID,
    CKR_BUFFER_TOO_SMALL,
    CKR_GENERAL_ERROR,
    CKR_OK,
)
from pkcs11_check.testcases import test_sensitivity

pytest_plugins = ["pytester"]


def _session() -> SimpleNamespace:
    return SimpleNamespace(raw=object(), sh=1, has_mechanism=lambda name: True)


# --- AES CKA_VALUE --------------------------------------------------------


def _reads_aes(*, claimed: bool, value_readable: bool):  # type: ignore[no-untyped-def]
    def _read(_raw: object, _sh: object, _handle: object, attr_list: list[int]) -> dict[int, Any]:
        if CKA_SENSITIVE in attr_list:
            return {CKA_SENSITIVE: True} if claimed else {CKA_SENSITIVE: False}
        if CKA_VALUE in attr_list:
            return {CKA_VALUE: b"\x00" * 32} if value_readable else {}
        return {}

    return _read


def _run_aes(monkeypatch: pytest.MonkeyPatch, *, claimed: bool, value_readable: bool) -> None:
    monkeypatch.setattr(test_sensitivity, "require_operational_aes_keygen", lambda *_a: None)
    monkeypatch.setattr(test_sensitivity, "gen_aes_key", lambda *_a, **_k: 1)
    monkeypatch.setattr(test_sensitivity, "destroy_quietly", lambda *_a, **_k: None)
    monkeypatch.setattr(
        test_sensitivity,
        "read_attributes",
        _reads_aes(claimed=claimed, value_readable=value_readable),
    )
    test_sensitivity.TestSensitiveKeyValue().test_sensitive_aes_value_not_readable(_session())


def test_aes_claimed_and_readable_fails(monkeypatch: pytest.MonkeyPatch) -> None:
    with pytest.raises(Failed) as excinfo:
        _run_aes(monkeypatch, claimed=True, value_readable=True)
    assert not isinstance(excinfo.value, XFailed)


def test_aes_not_claimed_xfails(monkeypatch: pytest.MonkeyPatch) -> None:
    with pytest.raises(pytest.xfail.Exception):
        _run_aes(monkeypatch, claimed=False, value_readable=True)


def test_aes_claimed_and_protected_passes(monkeypatch: pytest.MonkeyPatch) -> None:
    _run_aes(monkeypatch, claimed=True, value_readable=False)
    # N16: this correctly-protected case previously hit a dead branch (attr_or_record
    # was only called `if violated`, i.e. only once CKA_VALUE was already known
    # present) -- the absence produced ZERO report.jsonl record. It must now be a
    # visible record even though the test still passes overall.
    records = C.get_records()
    assert len(records) == 1
    assert records[0].reason == "honest_deviation"
    assert records[0].operation == "C_GetAttributeValue"
    # The mock returns a plain dict with no refusals channel, so no CKR was actually
    # observed for this absence -- it must not be invented.
    assert records[0].actual_ckr is None


# --- RSA CKA_PRIVATE_EXPONENT --------------------------------------------


def _reads_rsa(*, claimed: bool, value_readable: bool):  # type: ignore[no-untyped-def]
    def _read(_raw: object, _sh: object, _handle: object, attr_list: list[int]) -> dict[int, Any]:
        if CKA_SENSITIVE in attr_list:
            return {CKA_SENSITIVE: True} if claimed else {CKA_SENSITIVE: False}
        if CKA_PRIVATE_EXPONENT in attr_list:
            return {CKA_PRIVATE_EXPONENT: b"\x00" * 256} if value_readable else {}
        return {}

    return _read


def _run_rsa(monkeypatch: pytest.MonkeyPatch, *, claimed: bool, value_readable: bool) -> None:
    monkeypatch.setattr(test_sensitivity, "gen_rsa_keypair_or_xfail", lambda *_a, **_k: (1, 2))
    monkeypatch.setattr(test_sensitivity, "destroy_quietly", lambda *_a, **_k: None)
    monkeypatch.setattr(
        test_sensitivity,
        "read_attributes",
        _reads_rsa(claimed=claimed, value_readable=value_readable),
    )
    test_sensitivity.TestSensitiveKeyValue().test_sensitive_rsa_private_exponent_not_readable(
        _session()
    )


def test_rsa_claimed_and_readable_fails(monkeypatch: pytest.MonkeyPatch) -> None:
    with pytest.raises(Failed) as excinfo:
        _run_rsa(monkeypatch, claimed=True, value_readable=True)
    assert not isinstance(excinfo.value, XFailed)


def test_rsa_not_claimed_xfails(monkeypatch: pytest.MonkeyPatch) -> None:
    with pytest.raises(pytest.xfail.Exception):
        _run_rsa(monkeypatch, claimed=False, value_readable=True)


def test_rsa_claimed_and_protected_passes(monkeypatch: pytest.MonkeyPatch) -> None:
    _run_rsa(monkeypatch, claimed=True, value_readable=False)
    # N16: same dead-branch fix as the AES case above, for CKA_PRIVATE_EXPONENT.
    records = C.get_records()
    assert len(records) == 1
    assert records[0].reason == "honest_deviation"
    assert records[0].actual_ckr is None


def test_rsa_missing_sensitive_claim_but_exponent_readable_still_fails(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """F7 claim-sweep regression: gen_rsa_keypair_or_xfail() raises/xfails unless
    the module accepted CKA_SENSITIVE=True, so a missing readback must not
    downgrade a proven CKA_PRIVATE_EXPONENT leak to xfail."""

    def _read(_raw: object, _sh: object, _handle: object, attr_list: list[int]) -> dict[int, Any]:
        if CKA_PRIVATE_EXPONENT in attr_list:
            return {CKA_PRIVATE_EXPONENT: b"\x00" * 256}
        return {}

    monkeypatch.setattr(test_sensitivity, "gen_rsa_keypair_or_xfail", lambda *_a, **_k: (1, 2))
    monkeypatch.setattr(test_sensitivity, "destroy_quietly", lambda *_a, **_k: None)
    monkeypatch.setattr(test_sensitivity, "read_attributes", _read)

    with pytest.raises(Failed) as excinfo:
        test_sensitivity.TestSensitiveKeyValue().test_sensitive_rsa_private_exponent_not_readable(
            _session()
        )
    assert not isinstance(excinfo.value, XFailed)
    assert C.get_records()[-1].reason == "self_contradiction"


def test_missing_sensitive_claim_still_runs_raw_value_probe(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """F7 claim-sweep regression: gen_aes_key() raises unless C_GenerateKey
    returns CKR_OK, so reaching the value probe already proves creation-time
    acceptance of CKA_SENSITIVE=True -- a missing CKA_SENSITIVE readback must
    not downgrade a proven CKA_VALUE leak to a silent pass (mutation:
    restoring the pre-fix ``if sensitive is MISSING_ATTRIBUTE: return`` early
    exit -- which ran before ``_classify_sensitive_policy`` -- turns this back
    into a silent pass instead of a fail)."""
    reads: list[list[int]] = []

    def _read(_raw: object, _sh: object, _handle: object, attrs: list[int]) -> dict[int, Any]:
        reads.append(attrs)
        return {} if CKA_SENSITIVE in attrs else {CKA_VALUE: b"s" * 32}

    monkeypatch.setattr(test_sensitivity, "require_operational_aes_keygen", lambda *_a: None)
    monkeypatch.setattr(test_sensitivity, "gen_aes_key", lambda *_a, **_k: 1)
    monkeypatch.setattr(test_sensitivity, "destroy_quietly", lambda *_a, **_k: None)
    monkeypatch.setattr(test_sensitivity, "read_attributes", _read)

    with pytest.raises(Failed) as excinfo:
        test_sensitivity.TestSensitiveKeyValue().test_sensitive_aes_value_not_readable(_session())
    assert not isinstance(excinfo.value, XFailed)

    assert reads == [[CKA_SENSITIVE], [CKA_VALUE]]
    records = C.get_records()
    assert records[0].operation == "C_GetAttributeValue"
    assert records[0].detail is not None
    detail = records[0].detail
    assert detail is not None
    assert detail["attribute"]["id"] == int(CKA_SENSITIVE)
    assert records[-1].reason == "self_contradiction"


def test_mixed_sensitive_probe_is_not_short_circuited_by_missing_claim(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    label = b"p11chk-mixed-sensitive"

    monkeypatch.setattr(test_sensitivity, "import_secret_key", lambda *_a, **_k: 7)
    monkeypatch.setattr(test_sensitivity, "destroy_quietly", lambda *_a, **_k: None)
    monkeypatch.setattr(test_sensitivity, "read_attributes", lambda *_a, **_k: {})

    calls = 0

    def _get_attribute(_session: int, _handle: int, attrs: Any, count: int) -> int:
        nonlocal calls
        calls += 1
        assert count == 2
        if calls == 1:
            attrs[0].ulValueLen = CK_UNAVAILABLE_INFORMATION
            attrs[1].ulValueLen = len(label)
            ctypes.memmove(attrs[1].pValue, label, len(label))
            return int(CKR_ATTRIBUTE_SENSITIVE)
        ctypes.memmove(attrs[1].pValue, label, len(label))
        attrs[1].ulValueLen = len(label)
        return int(CKR_ATTRIBUTE_SENSITIVE)

    raw = SimpleNamespace(C_GetAttributeValue=_get_attribute)
    test_sensitivity.TestSensitiveKeyValue().test_get_attribute_value_mixed_sensitive_template_continues(
        _session_with_raw(raw)
    )

    assert C.get_records()[0].operation == "C_GetAttributeValue"


def test_present_malformed_sensitive_flag_is_hard_after_value_probe(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    reads: list[list[int]] = []

    def _read(_raw: object, _sh: object, _handle: object, attrs: list[int]) -> dict[int, Any]:
        reads.append(attrs)
        if CKA_SENSITIVE in attrs:
            return {CKA_SENSITIVE: 0}
        return {}

    monkeypatch.setattr(test_sensitivity, "require_operational_aes_keygen", lambda *_a: None)
    monkeypatch.setattr(test_sensitivity, "gen_aes_key", lambda *_a, **_k: 1)
    monkeypatch.setattr(test_sensitivity, "destroy_quietly", lambda *_a, **_k: None)
    monkeypatch.setattr(test_sensitivity, "read_attributes", _read)

    with pytest.raises(pytest.fail.Exception):
        test_sensitivity.TestSensitiveKeyValue().test_sensitive_aes_value_not_readable(_session())

    assert reads == [[CKA_SENSITIVE], [CKA_VALUE]]
    records = C.get_records()
    # The hard failure is still driven by the malformed CKA_SENSITIVE readback...
    assert records[0].reason == "wrong_result"
    # ...but the CKA_VALUE absence (a plain dict with no refusals channel -- no CKR was
    # observed for it) is now ALSO a visible record instead of the prior dead branch
    # (N16): it is a deviation, not silently dropped, since sensitive_is_conformant=True
    # only demotes an *observed* CKR_ATTRIBUTE_SENSITIVE refusal to conformant.
    assert records[-1].reason == "honest_deviation"
    assert records[-1].actual_ckr is None


def test_false_like_non_sensitive_value_is_present_and_hard(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(test_sensitivity, "require_operational_aes_keygen", lambda *_a: None)
    monkeypatch.setattr(test_sensitivity, "gen_aes_key", lambda *_a, **_k: 1)
    monkeypatch.setattr(test_sensitivity, "destroy_quietly", lambda *_a, **_k: None)
    monkeypatch.setattr(
        test_sensitivity,
        "read_attributes",
        lambda *_a, **_k: {CKA_VALUE: b""},
    )

    with pytest.raises(pytest.fail.Exception):
        test_sensitivity.TestSensitiveKeyValue().test_non_sensitive_aes_value_readable(_session())

    assert C.get_records()[0].reason == "wrong_result"


def test_rejected_sensitive_read_with_leak_keeps_hard_leak_finding(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    secret = bytes.fromhex("00112233445566778899aabbccddeeff102132435465768798a9bacbdcedfe0f")
    monkeypatch.setattr(test_sensitivity, "import_secret_key", lambda *_a, **_k: 7)
    monkeypatch.setattr(test_sensitivity, "destroy_quietly", lambda *_a, **_k: None)
    monkeypatch.setattr(
        test_sensitivity,
        "read_attributes",
        lambda *_a, **_k: {CKA_SENSITIVE: True},
    )

    def _get_attribute(_session: int, _handle: int, attrs: Any, _count: int) -> int:
        ctypes.memmove(attrs[0].pValue, secret, len(secret))
        return int(CKR_GENERAL_ERROR)

    raw = SimpleNamespace(C_GetAttributeValue=_get_attribute)
    with pytest.raises(pytest.fail.Exception):
        test_sensitivity.TestSensitiveKeyValue().test_sensitive_value_not_copied_on_rejected_get_attribute(
            _session_with_raw(raw)
        )

    records = C.get_records()
    assert records[-1].reason == "self_contradiction"
    assert records[-1].operation == "C_GetAttributeValue"


@pytest.mark.parametrize("fragment_length", [1, 15])
def test_attribute_sensitive_short_fragment_leak_is_hard_without_claim(
    monkeypatch: pytest.MonkeyPatch,
    fragment_length: int,
) -> None:
    secret = bytes.fromhex("00112233445566778899aabbccddeeff102132435465768798a9bacbdcedfe0f")
    monkeypatch.setattr(test_sensitivity, "import_secret_key", lambda *_a, **_k: 7)
    monkeypatch.setattr(test_sensitivity, "destroy_quietly", lambda *_a, **_k: None)
    monkeypatch.setattr(test_sensitivity, "read_attributes", lambda *_a, **_k: {})

    def _get_attribute(_session: int, _handle: int, attrs: Any, _count: int) -> int:
        ctypes.memmove(attrs[0].pValue, secret, fragment_length)
        return int(CKR_ATTRIBUTE_SENSITIVE)

    raw = SimpleNamespace(C_GetAttributeValue=_get_attribute)
    with pytest.raises(pytest.fail.Exception):
        test_sensitivity.TestSensitiveKeyValue().test_sensitive_value_not_copied_on_rejected_get_attribute(
            _session_with_raw(raw)
        )

    record = C.get_records()[-1]
    assert record.reason == "self_contradiction"
    assert record.actual_ckr == "CKR_ATTRIBUTE_SENSITIVE"
    assert record.detail is not None
    assert record.detail["copied_fragment_length"] == fragment_length


def test_rejected_sensitive_read_zeroed_buffer_is_not_a_leak(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A provider zeroing the whole output must not match a secret's leading 00."""
    secret = bytes.fromhex("00112233445566778899aabbccddeeff102132435465768798a9bacbdcedfe0f")
    monkeypatch.setattr(test_sensitivity, "import_secret_key", lambda *_a, **_k: 7)
    monkeypatch.setattr(test_sensitivity, "destroy_quietly", lambda *_a, **_k: None)
    monkeypatch.setattr(test_sensitivity, "read_attributes", lambda *_a, **_k: {})

    def _get_attribute(_session: int, _handle: int, attrs: Any, _count: int) -> int:
        ctypes.memset(attrs[0].pValue, 0, len(secret))
        attrs[0].ulValueLen = CK_UNAVAILABLE_INFORMATION
        return int(CKR_ATTRIBUTE_SENSITIVE)

    raw = SimpleNamespace(C_GetAttributeValue=_get_attribute)
    test_sensitivity.TestSensitiveKeyValue().test_sensitive_value_not_copied_on_rejected_get_attribute(
        _session_with_raw(raw)
    )
    assert not any(record.reason == "self_contradiction" for record in C.get_records())


def test_missing_sensitive_claim_with_clean_ok_readback_still_fails(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """F7 claim-sweep regression: import_secret_key() raises unless C_CreateObject
    returns CKR_OK, so reaching the raw-buffer probe already proves creation-time
    acceptance of CKA_SENSITIVE=True. Here C_GetAttributeValue cleanly returns
    CKR_OK (not the fragment-leak path covered above), so this exercises the
    final ``_classify_sensitive_policy`` call directly: a missing CKA_SENSITIVE
    readback must not downgrade this proven CKA_VALUE leak to xfail (mutation:
    restoring the pre-fix ``if sensitive is MISSING_ATTRIBUTE: return`` early
    exit -- which ran before ``_classify_sensitive_policy`` -- turns this back
    into a silent pass instead of a fail)."""
    secret = bytes.fromhex("00112233445566778899aabbccddeeff102132435465768798a9bacbdcedfe0f")
    monkeypatch.setattr(test_sensitivity, "import_secret_key", lambda *_a, **_k: 7)
    monkeypatch.setattr(test_sensitivity, "destroy_quietly", lambda *_a, **_k: None)
    monkeypatch.setattr(test_sensitivity, "read_attributes", lambda *_a, **_k: {})

    def _get_attribute(_session: int, _handle: int, attrs: Any, _count: int) -> int:
        ctypes.memmove(attrs[0].pValue, secret, len(secret))
        return int(CKR_OK)

    raw = SimpleNamespace(C_GetAttributeValue=_get_attribute)
    with pytest.raises(Failed) as ei:
        test_sensitivity.TestSensitiveKeyValue().test_sensitive_value_not_copied_on_rejected_get_attribute(
            _session_with_raw(raw)
        )
    assert not isinstance(ei.value, XFailed)
    assert C.get_records()[-1].reason == "self_contradiction"


@pytest.mark.parametrize(
    ("fragment_offset", "fragment_length"),
    [(8, 4), (24, 8)],
    ids=["interior", "suffix"],
)
@pytest.mark.parametrize("zero_first", [False, True])
@pytest.mark.parametrize("claimed", [False, True])
def test_rejected_sensitive_read_offset_fragment_leak_is_hard_without_claim(
    monkeypatch: pytest.MonkeyPatch,
    fragment_offset: int,
    fragment_length: int,
    zero_first: bool,
    claimed: bool,
) -> None:
    """Known bytes copied away from offset zero remain independently detectable."""
    secret = bytes.fromhex("00112233445566778899aabbccddeeff102132435465768798a9bacbdcedfe0f")
    monkeypatch.setattr(test_sensitivity, "import_secret_key", lambda *_a, **_k: 7)
    monkeypatch.setattr(test_sensitivity, "destroy_quietly", lambda *_a, **_k: None)
    monkeypatch.setattr(
        test_sensitivity,
        "read_attributes",
        lambda *_a, **_k: {CKA_SENSITIVE: True} if claimed else {},
    )

    def _get_attribute(_session: int, _handle: int, attrs: Any, _count: int) -> int:
        if zero_first:
            ctypes.memset(attrs[0].pValue, 0, len(secret))
        destination = int(attrs[0].pValue) + fragment_offset
        ctypes.memmove(
            destination,
            secret[fragment_offset : fragment_offset + fragment_length],
            fragment_length,
        )
        return int(CKR_ATTRIBUTE_SENSITIVE)

    raw = SimpleNamespace(C_GetAttributeValue=_get_attribute)
    with pytest.raises(pytest.fail.Exception):
        test_sensitivity.TestSensitiveKeyValue().test_sensitive_value_not_copied_on_rejected_get_attribute(
            _session_with_raw(raw)
        )

    record = C.get_records()[-1]
    assert record.reason == "self_contradiction"
    assert record.detail is not None
    assert record.detail["copied_fragment_offset"] == fragment_offset
    assert record.detail["copied_fragment_length"] == fragment_length


@pytest.mark.parametrize("rv", [CKR_ATTRIBUTE_TYPE_INVALID, CKR_BUFFER_TOO_SMALL])
@pytest.mark.parametrize("reported_length", [0, 100, CK_UNAVAILABLE_INFORMATION])
def test_mixed_partial_return_validates_length_before_inspecting_bytes(
    monkeypatch: pytest.MonkeyPatch,
    rv: int,
    reported_length: int,
) -> None:
    monkeypatch.setattr(test_sensitivity, "import_secret_key", lambda *_a, **_k: 7)
    monkeypatch.setattr(test_sensitivity, "destroy_quietly", lambda *_a, **_k: None)
    monkeypatch.setattr(
        test_sensitivity, "read_attributes", lambda *_a, **_k: {CKA_SENSITIVE: True}
    )

    def _get_attribute(_session: int, _handle: int, attrs: Any, _count: int) -> int:
        attrs[0].ulValueLen = CK_UNAVAILABLE_INFORMATION
        attrs[1].ulValueLen = reported_length
        return int(rv)

    unavailable = reported_length == CK_UNAVAILABLE_INFORMATION
    expected_exception = pytest.xfail.Exception if unavailable else pytest.fail.Exception
    with pytest.raises(expected_exception) as raised:
        test_sensitivity.TestSensitiveKeyValue().test_get_attribute_value_mixed_sensitive_template_continues(
            _session_with_raw(SimpleNamespace(C_GetAttributeValue=_get_attribute))
        )
    records = C.get_records()
    assert any(record.reason == "nonspec_reject" for record in records)
    row_record = next(record for record in records if "safe row" in record.label)
    assert row_record.reason == ("not_operational" if unavailable else "wrong_result")
    assert row_record.operation == "C_GetAttributeValue"
    assert row_record.detail is not None
    assert row_record.detail["actual"] == reported_length
    assert not any(record.label.endswith("safe row value") for record in records)
    if not unavailable:
        assert getattr(raised.value, "_pkcs11_check_classification") == row_record


def test_mixed_probe_keeps_safe_row_independent_when_claim_missing(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    label = b"p11chk-mixed-sensitive"
    monkeypatch.setattr(test_sensitivity, "import_secret_key", lambda *_a, **_k: 7)
    monkeypatch.setattr(test_sensitivity, "destroy_quietly", lambda *_a, **_k: None)
    monkeypatch.setattr(test_sensitivity, "read_attributes", lambda *_a, **_k: {})

    def _get_attribute(_session: int, _handle: int, attrs: Any, _count: int) -> int:
        attrs[0].ulValueLen = CK_UNAVAILABLE_INFORMATION
        attrs[1].ulValueLen = len(label) - 1
        return int(CKR_ATTRIBUTE_SENSITIVE)

    raw = SimpleNamespace(C_GetAttributeValue=_get_attribute)
    with pytest.raises(pytest.fail.Exception):
        test_sensitivity.TestSensitiveKeyValue().test_get_attribute_value_mixed_sensitive_template_continues(
            _session_with_raw(raw)
        )
    assert any(
        record.label == "C_GetAttributeValue mixed safe row length" for record in C.get_records()
    )


@pytest.mark.parametrize("rv", [CKR_ATTRIBUTE_TYPE_INVALID, CKR_BUFFER_TOO_SMALL])
def test_mixed_partial_return_checks_safe_row_with_claim(
    monkeypatch: pytest.MonkeyPatch,
    rv: int,
) -> None:
    label = b"p11chk-mixed-sensitive"
    monkeypatch.setattr(test_sensitivity, "import_secret_key", lambda *_a, **_k: 7)
    monkeypatch.setattr(test_sensitivity, "destroy_quietly", lambda *_a, **_k: None)
    monkeypatch.setattr(
        test_sensitivity,
        "read_attributes",
        lambda *_a, **_k: {CKA_SENSITIVE: True},
    )

    def _get_attribute(_session: int, _handle: int, attrs: Any, _count: int) -> int:
        attrs[0].ulValueLen = CK_UNAVAILABLE_INFORMATION
        attrs[1].ulValueLen = len(label)
        ctypes.memmove(attrs[1].pValue, label, len(label))
        return int(rv)

    raw = SimpleNamespace(C_GetAttributeValue=_get_attribute)
    with pytest.raises(pytest.xfail.Exception):
        test_sensitivity.TestSensitiveKeyValue().test_get_attribute_value_mixed_sensitive_template_continues(
            _session_with_raw(raw)
        )
    assert any(
        record.reason == "nonspec_reject" and record.actual_ckr is not None
        for record in C.get_records()
    )


def test_extractable_attribute_type_invalid_is_visible_deviation(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(test_sensitivity, "require_operational_aes_keygen", lambda *_a: None)
    monkeypatch.setattr(test_sensitivity, "gen_aes_key", lambda *_a, **_k: 1)
    monkeypatch.setattr(test_sensitivity, "destroy_quietly", lambda *_a, **_k: None)

    def _read(*_args: Any, **_kwargs: Any) -> dict[int, Any]:
        raise CkrAssertionError("CKA_EXTRACTABLE unsupported", int(CKR_ATTRIBUTE_TYPE_INVALID))

    monkeypatch.setattr(test_sensitivity, "read_attributes", _read)

    with pytest.raises(pytest.xfail.Exception):
        test_sensitivity.TestExtractableEnforcement().test_non_extractable_by_default(_session())

    records = C.get_records()
    assert records[-1].reason == "honest_deviation"
    assert records[-1].operation == "C_GetAttributeValue"
    assert records[-1].mechanism == "CKM_AES_KEY_GEN"
    assert records[-1].actual_ckr == "CKR_ATTRIBUTE_TYPE_INVALID"


def _session_with_raw(raw: object) -> SimpleNamespace:
    return SimpleNamespace(raw=raw, sh=1, has_mechanism=lambda _name: True)


# --- Task 8: canonical reducer migration -------------------------------------
#
# The mixed-template caller defers three records here: a malformed
# CKA_SENSITIVE claim (wrong_result/metadata/MEDIUM fail), a wrong safe-row
# length (wrong_result/policy/MEDIUM fail), and the non-True claim deviation
# (honest_deviation/policy/LOW xfail). The old selector keys on (fail?,
# severity) only, so the earlier metadata record wins by position; the
# canonical reducer breaks the MEDIUM tie on kind, so the policy record wins.
# Occurrences are identical under both selectors -- only the headline moves.


def _run_mixed_claim_and_safe_row_flip(monkeypatch: pytest.MonkeyPatch) -> None:
    label = b"p11chk-mixed-sensitive"
    monkeypatch.setattr(test_sensitivity, "import_secret_key", lambda *_a, **_k: 7)
    monkeypatch.setattr(test_sensitivity, "destroy_quietly", lambda *_a, **_k: None)
    monkeypatch.setattr(
        test_sensitivity, "read_attributes", lambda *_a, **_k: {CKA_SENSITIVE: b"\x00\x01"}
    )

    def _get_attribute(_sh: int, _handle: int, attrs: Any, _count: int) -> int:
        attrs[1].ulValueLen = len(label) + 1
        return int(CKR_ATTRIBUTE_SENSITIVE)

    raw = SimpleNamespace(C_GetAttributeValue=_get_attribute)
    test_sensitivity.TestSensitiveKeyValue().test_get_attribute_value_mixed_sensitive_template_continues(
        _session_with_raw(raw)
    )


def test_mixed_malformed_claim_selects_policy_headline(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    with pytest.raises(Failed) as excinfo:
        _run_mixed_claim_and_safe_row_flip(monkeypatch)
    assert "unexpected value length" in str(excinfo.value)
    records = C.get_records()
    assert [(r.reason, r.outcome, r.severity, r.kind) for r in records] == [
        ("wrong_result", "fail", "MEDIUM", "metadata"),
        ("wrong_result", "fail", "MEDIUM", "policy"),
        ("honest_deviation", "xfail", "LOW", "policy"),
    ]
    assert records[1].summary in str(excinfo.value)


def _mixed_flip_child_source() -> str:
    return (
        "from types import SimpleNamespace\n"
        "from pkcs11_check.raw.types_std import CKA_SENSITIVE, CKR_ATTRIBUTE_SENSITIVE\n"
        "from pkcs11_check.testcases import test_sensitivity\n"
        "\n"
        "def test_task8_mixed_flip_child():\n"
        "    label = b'p11chk-mixed-sensitive'\n"
        "    test_sensitivity.import_secret_key = lambda *_a, **_k: 7\n"
        "    test_sensitivity.destroy_quietly = lambda *_a, **_k: None\n"
        '    test_sensitivity.read_attributes = lambda *_a, **_k: {CKA_SENSITIVE: b"\\x00\\x01"}\n'
        "    def _get_attribute(_sh, _handle, attrs, _count):\n"
        "        attrs[1].ulValueLen = len(label) + 1\n"
        "        return int(CKR_ATTRIBUTE_SENSITIVE)\n"
        "    raw = SimpleNamespace(C_GetAttributeValue=_get_attribute)\n"
        "    rs = SimpleNamespace(raw=raw, sh=1, has_mechanism=lambda _n: True)\n"
        "    test_sensitivity.TestSensitiveKeyValue()"
        ".test_get_attribute_value_mixed_sensitive_template_continues(rs)\n"
    )


def test_mixed_flip_wire_headline_is_policy(pytester: pytest.Pytester) -> None:
    pytester.makepyfile(test_task8_mixed_flip=_mixed_flip_child_source())
    result = pytester.runpytest_subprocess("--report-log=report.jsonl", "-q")
    result.assert_outcomes(failed=1)
    entries_text = (pytester.path / "report.jsonl").read_text(encoding="utf-8")
    wire = [json.loads(line) for line in entries_text.splitlines() if line.strip()]
    call = next(r for r in wire if r.get("when") == "call")
    assert call["outcome"] == "failed"
    assert "unexpected value length" in json.dumps(call["longrepr"])
    entries = dict(call["user_properties"])["pkcs11_classification"]
    assert [entry["reason"] for entry in entries] == [
        "wrong_result",
        "wrong_result",
        "honest_deviation",
    ]
    assert entries[1]["label"] == "C_GetAttributeValue mixed safe row length"
