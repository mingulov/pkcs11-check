"""Operation/mechanism threading and record form for the negative-RV helpers.

Pins the ``classify_negative_rv`` / ``reject_or_classify`` family after
operation/mechanism threading plus the ``negative_rv_record`` record-form
entry: explicit params land on the emitted record, ambient context still
applies when they are absent, the record form returns (never raises) a
record identical to the raising form's under default summary handling, and
default-argument records stay byte-identical to the frozen base behavior
(captured at ``285ca1a7`` before the refactor).

The key-usage-policy consumer (``_record_policy_negative_rv``) is pinned
through its one function for all three call shapes; its vendor and
undefined-RV arms use template summaries (no-summary mode), matching its
frozen behavior rather than the raising form's custom texts.
"""

from __future__ import annotations

import ast
from dataclasses import asdict
from pathlib import Path
from typing import Any

import pytest
from _pytest.outcomes import Failed

from pkcs11_check import classification as C  # noqa: N812
from pkcs11_check.raw.rv import CkrAssertionError
from pkcs11_check.raw.types_std import (
    CKR_FUNCTION_FAILED,
    CKR_KEY_FUNCTION_NOT_PERMITTED,
    CKR_OK,
    CKR_VENDOR_DEFINED,
)
from pkcs11_check.testcases import conftest as negative_rv_helpers
from pkcs11_check.testcases.conftest import classify_negative_rv, reject_or_classify
from pkcs11_check.testcases.test_key_usage_policy import (
    _classify_policy_negative_rv,
    _record_policy_negative_rv,
)

_EXPECTED = (CKR_KEY_FUNCTION_NOT_PERMITTED,)
_LABEL = "frozen-pin"
_VENDOR_RV = int(CKR_VENDOR_DEFINED) + 1
_UNDEFINED_RV = 0x7FFFFFFF


def _negative_rv_record(*args: Any, **kwargs: Any) -> C.Classification | None:
    """Late-bound ``negative_rv_record`` so RED shows per-test failures."""
    return negative_rv_helpers.negative_rv_record(*args, **kwargs)


def _exc(rv: int) -> CkrAssertionError:
    return CkrAssertionError(f"rv={rv}", rv)


# Frozen base records (asdict) captured at 285ca1a7 with label "frozen-pin"
# and expected (CKR_KEY_FUNCTION_NOT_PERMITTED,). Full literals: any drift
# in any field fails the byte-identity gate.
_FROZEN_OK: dict[str, Any] = {
    "actual_ckr": "CKR_OK",
    "call": None,
    "detail": None,
    "expected_ckr": ["CKR_KEY_FUNCTION_NOT_PERMITTED"],
    "kind": None,
    "label": "frozen-pin",
    "mechanism": None,
    "operation": None,
    "outcome": "fail",
    "params": None,
    "reason": "accepted_invalid",
    "schema": 1,
    "severity": "HIGH",
    "source": None,
    "spec_ref": "",
    "summary": "frozen-pin: accepted invalid (CKR_OK) -- must reject",
    "vector_id": None,
}
_FROZEN_CLEAN: dict[str, Any] = {
    "actual_ckr": "CKR_FUNCTION_FAILED",
    "call": None,
    "detail": None,
    "expected_ckr": ["CKR_KEY_FUNCTION_NOT_PERMITTED"],
    "kind": None,
    "label": "frozen-pin",
    "mechanism": None,
    "operation": None,
    "outcome": "xfail",
    "params": None,
    "reason": "nonspec_reject",
    "schema": 1,
    "severity": "LOW",
    "source": None,
    "spec_ref": "",
    "summary": "frozen-pin: expected ['CKR_KEY_FUNCTION_NOT_PERMITTED'], got CKR_FUNCTION_FAILED",
    "vector_id": None,
}
_FROZEN_VENDOR: dict[str, Any] = {
    "actual_ckr": "0x80000001",
    "call": None,
    "detail": None,
    "expected_ckr": ["CKR_KEY_FUNCTION_NOT_PERMITTED"],
    "kind": None,
    "label": "frozen-pin",
    "mechanism": None,
    "operation": None,
    "outcome": "xfail",
    "params": None,
    "reason": "nonspec_reject",
    "schema": 1,
    "severity": "LOW",
    "source": None,
    "spec_ref": "",
    "summary": "frozen-pin: rejected with vendor-defined CK_RV 0x80000001, "
    "expected ['CKR_KEY_FUNCTION_NOT_PERMITTED']; "
    "vendor code 0x80000001, meaning unknown to this framework",
    "vector_id": None,
}
_FROZEN_UNDEFINED: dict[str, Any] = {
    "actual_ckr": "0x7fffffff",
    "call": None,
    "detail": None,
    "expected_ckr": ["CKR_KEY_FUNCTION_NOT_PERMITTED"],
    "kind": "metadata",
    "label": "frozen-pin",
    "mechanism": None,
    "operation": None,
    "outcome": "fail",
    "params": None,
    "reason": "self_contradiction",
    "schema": 1,
    "severity": "HIGH",
    "source": None,
    "spec_ref": "",
    "summary": "frozen-pin: rejected with undefined CK_RV 0x7fffffff, "
    "expected ['CKR_KEY_FUNCTION_NOT_PERMITTED']",
    "vector_id": None,
}

# Frozen policy-consumer records: the encapsulate call shape as full
# literals; the other two call shapes differ ONLY in the operation /
# mechanism / spec_ref triple (verified field-by-field at capture).
_FROZEN_POLICY_OK: dict[str, Any] = {
    "actual_ckr": "CKR_OK",
    "call": None,
    "detail": None,
    "expected_ckr": ["CKR_KEY_FUNCTION_NOT_PERMITTED"],
    "kind": "policy",
    "label": "frozen-pin",
    "mechanism": "CKM_ML_KEM",
    "operation": "C_EncapsulateKey",
    "outcome": "fail",
    "params": None,
    "reason": "accepted_invalid",
    "schema": 1,
    "severity": "CRITICAL",
    "source": None,
    "spec_ref": "PKCS#11 v3.2 · C_EncapsulateKey · CKM_ML_KEM",
    "summary": "frozen-pin: accepted invalid (CKR_OK) -- must reject",
    "vector_id": None,
}
_FROZEN_POLICY_CLEAN: dict[str, Any] = {
    "actual_ckr": "CKR_FUNCTION_FAILED",
    "call": None,
    "detail": None,
    "expected_ckr": ["CKR_KEY_FUNCTION_NOT_PERMITTED"],
    "kind": "policy",
    "label": "frozen-pin",
    "mechanism": "CKM_ML_KEM",
    "operation": "C_EncapsulateKey",
    "outcome": "xfail",
    "params": None,
    "reason": "nonspec_reject",
    "schema": 1,
    "severity": "LOW",
    "source": None,
    "spec_ref": "PKCS#11 v3.2 · C_EncapsulateKey · CKM_ML_KEM",
    "summary": "frozen-pin: expected ['CKR_KEY_FUNCTION_NOT_PERMITTED'], got CKR_FUNCTION_FAILED",
    "vector_id": None,
}
_FROZEN_POLICY_VENDOR: dict[str, Any] = {
    "actual_ckr": "0x80000001",
    "call": None,
    "detail": None,
    "expected_ckr": ["CKR_KEY_FUNCTION_NOT_PERMITTED"],
    "kind": "policy",
    "label": "frozen-pin",
    "mechanism": "CKM_ML_KEM",
    "operation": "C_EncapsulateKey",
    "outcome": "xfail",
    "params": None,
    "reason": "nonspec_reject",
    "schema": 1,
    "severity": "LOW",
    "source": None,
    "spec_ref": "PKCS#11 v3.2 · C_EncapsulateKey · CKM_ML_KEM",
    "summary": "frozen-pin: expected ['CKR_KEY_FUNCTION_NOT_PERMITTED'], got 0x80000001; "
    "vendor code 0x80000001, meaning unknown to this framework",
    "vector_id": None,
}
_FROZEN_POLICY_UNDEFINED: dict[str, Any] = {
    "actual_ckr": "0x7fffffff",
    "call": None,
    "detail": None,
    "expected_ckr": ["CKR_KEY_FUNCTION_NOT_PERMITTED"],
    "kind": "metadata",
    "label": "frozen-pin",
    "mechanism": "CKM_ML_KEM",
    "operation": "C_EncapsulateKey",
    "outcome": "fail",
    "params": None,
    "reason": "self_contradiction",
    "schema": 1,
    "severity": "HIGH",
    "source": None,
    "spec_ref": "PKCS#11 v3.2 · C_EncapsulateKey · CKM_ML_KEM",
    "summary": "frozen-pin: expected ['CKR_KEY_FUNCTION_NOT_PERMITTED'], got 0x7fffffff",
    "vector_id": None,
}

# The three _record_policy_negative_rv call shapes pinned through the one
# function: (shape name, operation, mechanism). The first covers the
# immediate-classify path sites (AES/RSA/KEM legs); the other two are the
# deferred ML-KEM encapsulate / decapsulate legs.
_POLICY_SHAPES: tuple[tuple[str, str, str], ...] = (
    ("encrypt_init_aes", "C_EncryptInit", "CKM_AES_ECB"),
    ("encapsulate_kem", "C_EncapsulateKey", "CKM_ML_KEM"),
    ("decapsulate_kem", "C_DecapsulateKey", "CKM_ML_KEM"),
)

# Bounded ckr/ migration inventory: single-operation sites that already know
# their operation (all mechanism-free, so mechanism stays default). Each
# entry is (relative path, label anchor, operation).
_MIGRATED_CKR_SITES: tuple[tuple[str, str, str], ...] = (
    ("ckr/test_ckr_random.py", "C_SeedRandom", "C_SeedRandom"),
    ("ckr/test_ckr_random.py", "C_GenerateRandom with zero length", "C_GenerateRandom"),
    ("ckr/test_ckr_state.py", "C_SetOperationState", "C_SetOperationState"),
    (
        "ckr/test_ckr_slot_token.py",
        "C_GetMechanismInfo for a non-existent mechanism",
        "C_GetMechanismInfo",
    ),
    (
        "ckr/test_ckr_slot_token.py",
        "C_GetMechanismInfo for unadvertised standard mechanism",
        "C_GetMechanismInfo",
    ),
)


def _raising_record(rv: int, **kwargs: Any) -> C.Classification:
    """Drive the raising form and return its single emitted record."""
    with pytest.raises((Failed, pytest.xfail.Exception)):
        classify_negative_rv(rv, _EXPECTED, label=_LABEL, **kwargs)
    [record] = C.get_records()
    return record


def _rejecting_record(exc: CkrAssertionError | None, **kwargs: Any) -> C.Classification:
    """Drive reject_or_classify and return its single emitted record."""
    with pytest.raises((Failed, pytest.xfail.Exception)):
        reject_or_classify(exc, _EXPECTED, label=_LABEL, **kwargs)
    [record] = C.get_records()
    return record


# ---------------------------------------------------------------------------
# Explicit operation/mechanism params land on the emitted record
# ---------------------------------------------------------------------------


def test_explicit_operation_mechanism_land_on_fail_record() -> None:
    record = _raising_record(
        int(CKR_OK), kind="policy", operation="C_EncryptInit", mechanism="CKM_AES_ECB"
    )
    assert record.operation == "C_EncryptInit"
    assert record.mechanism == "CKM_AES_ECB"
    assert record.spec_ref == "PKCS#11 v3.2 · C_EncryptInit · CKM_AES_ECB"
    assert record.summary == "frozen-pin: accepted invalid (CKR_OK) -- must reject"


def test_explicit_operation_mechanism_land_on_xfail_record() -> None:
    record = _raising_record(
        int(CKR_FUNCTION_FAILED), operation="C_Decrypt", mechanism="CKM_AES_CBC"
    )
    assert record.operation == "C_Decrypt"
    assert record.mechanism == "CKM_AES_CBC"
    assert record.spec_ref == "PKCS#11 v3.2 · C_Decrypt · CKM_AES_CBC"


def test_explicit_params_override_stale_ambient_context() -> None:
    """An explicit op/mech wins over unrelated ambient context (Task 0 leak)."""
    C.set_mechanism("CKM_UNRELATED", "C_UnrelatedOp")
    record = _raising_record(
        int(CKR_FUNCTION_FAILED), operation="C_EncapsulateKey", mechanism="CKM_ML_KEM"
    )
    assert record.operation == "C_EncapsulateKey"
    assert record.mechanism == "CKM_ML_KEM"
    assert record.spec_ref == "PKCS#11 v3.2 · C_EncapsulateKey · CKM_ML_KEM"


def test_absent_params_still_inherit_ambient_context() -> None:
    """Default calls keep the ambient-inheritance behavior (no silent drop)."""
    C.set_mechanism("CKM_AES_ECB", "C_Encrypt")
    record = _raising_record(int(CKR_FUNCTION_FAILED))
    assert record.operation == "C_Encrypt"
    assert record.mechanism == "CKM_AES_ECB"


def test_reject_or_classify_threads_explicit_operation_mechanism() -> None:
    record = _rejecting_record(
        _exc(int(CKR_FUNCTION_FAILED)), operation="C_Sign", mechanism="CKM_RSA_PKCS"
    )
    assert record.operation == "C_Sign"
    assert record.mechanism == "CKM_RSA_PKCS"
    assert record.spec_ref == "PKCS#11 v3.2 · C_Sign · CKM_RSA_PKCS"


def test_reject_or_classify_none_arm_threads_explicit_operation() -> None:
    record = _rejecting_record(None, kind="crypto", operation="C_Verify")
    assert record.reason == "accepted_invalid"
    assert record.operation == "C_Verify"
    assert record.summary == "frozen-pin: accepted invalid (CKR_OK) -- must reject"


# ---------------------------------------------------------------------------
# Record form: returns (never raises), identical under default summary handling
# ---------------------------------------------------------------------------


def test_record_form_returns_fail_record_without_raising() -> None:
    record = _negative_rv_record(int(CKR_OK), _EXPECTED, label=_LABEL)
    assert record is not None
    assert asdict(record) == _FROZEN_OK
    assert C.get_records() == [record]


def test_record_form_matches_raising_form_on_clean_reject() -> None:
    assert asdict(_negative_rv_record(int(CKR_FUNCTION_FAILED), _EXPECTED, label=_LABEL)) == (
        _FROZEN_CLEAN
    )


def test_record_form_matches_raising_form_on_vendor_reject() -> None:
    record = _negative_rv_record(_VENDOR_RV, _EXPECTED, label=_LABEL)
    assert record is not None
    assert record.reason == "nonspec_reject"
    assert record.outcome == "xfail"
    assert asdict(record) == _FROZEN_VENDOR


def test_record_form_matches_raising_form_on_undefined_rv() -> None:
    record = _negative_rv_record(_UNDEFINED_RV, _EXPECTED, label=_LABEL)
    assert record is not None
    assert record.reason == "self_contradiction"
    assert record.kind == "metadata"
    assert record.outcome == "fail"
    assert asdict(record) == _FROZEN_UNDEFINED


def test_record_form_returns_none_on_expected_rejection() -> None:
    assert _negative_rv_record(int(CKR_KEY_FUNCTION_NOT_PERMITTED), _EXPECTED, label=_LABEL) is None
    assert C.get_records() == []


def test_record_form_allow_ok_returns_none_on_accept() -> None:
    assert _negative_rv_record(int(CKR_OK), _EXPECTED, label=_LABEL, allow_ok=True) is None
    assert C.get_records() == []


def test_record_form_threads_explicit_operation_mechanism() -> None:
    record = _negative_rv_record(
        int(CKR_FUNCTION_FAILED),
        _EXPECTED,
        label=_LABEL,
        operation="C_Decrypt",
        mechanism="CKM_AES_CBC",
    )
    assert record is not None
    assert record.operation == "C_Decrypt"
    assert record.mechanism == "CKM_AES_CBC"
    assert record.spec_ref == "PKCS#11 v3.2 · C_Decrypt · CKM_AES_CBC"
    assert (
        record.summary
        == "frozen-pin: expected ['CKR_KEY_FUNCTION_NOT_PERMITTED'], got CKR_FUNCTION_FAILED"
    )


def test_record_form_none_summary_selects_template_text() -> None:
    """No-summary mode: vendor/undefined arms use template summaries (policy shape)."""
    vendor = _negative_rv_record(_VENDOR_RV, _EXPECTED, label=_LABEL, summary=None)
    assert vendor is not None
    assert vendor.summary == (
        "frozen-pin: expected ['CKR_KEY_FUNCTION_NOT_PERMITTED'], got 0x80000001"
        "; vendor code 0x80000001, meaning unknown to this framework"
    )
    undefined = _negative_rv_record(_UNDEFINED_RV, _EXPECTED, label=_LABEL, summary=None)
    assert undefined is not None
    assert undefined.summary == (
        "frozen-pin: expected ['CKR_KEY_FUNCTION_NOT_PERMITTED'], got 0x7fffffff"
    )
    accepted = _negative_rv_record(int(CKR_OK), _EXPECTED, label=_LABEL, summary=None)
    assert accepted is not None
    assert accepted.summary == (
        "frozen-pin: expected ['CKR_KEY_FUNCTION_NOT_PERMITTED'], got CKR_OK"
    )


# ---------------------------------------------------------------------------
# Byte-identity: default-argument records equal the frozen base records
# ---------------------------------------------------------------------------


def test_default_records_byte_identical_to_base() -> None:
    assert asdict(_raising_record(int(CKR_OK))) == _FROZEN_OK
    C.clear()
    assert asdict(_raising_record(int(CKR_FUNCTION_FAILED))) == _FROZEN_CLEAN
    C.clear()
    assert asdict(_raising_record(_VENDOR_RV)) == _FROZEN_VENDOR
    C.clear()
    assert asdict(_raising_record(_UNDEFINED_RV)) == _FROZEN_UNDEFINED
    C.clear()
    classify_negative_rv(int(CKR_KEY_FUNCTION_NOT_PERMITTED), _EXPECTED, label=_LABEL)
    assert C.get_records() == []


def test_reject_records_byte_identical_to_base() -> None:
    assert asdict(_rejecting_record(None)) == _FROZEN_OK
    C.clear()
    assert asdict(_rejecting_record(_exc(int(CKR_FUNCTION_FAILED)))) == _FROZEN_CLEAN
    C.clear()
    assert asdict(_rejecting_record(_exc(_VENDOR_RV))) == _FROZEN_VENDOR
    C.clear()
    assert asdict(_rejecting_record(_exc(_UNDEFINED_RV))) == _FROZEN_UNDEFINED
    C.clear()
    reject_or_classify(_exc(int(CKR_KEY_FUNCTION_NOT_PERMITTED)), _EXPECTED, label=_LABEL)
    assert C.get_records() == []


# ---------------------------------------------------------------------------
# Mandatory consumer: all three call shapes through the one function
# ---------------------------------------------------------------------------


def _policy_shape_expected(
    frozen: dict[str, Any], operation: str, mechanism: str
) -> dict[str, Any]:
    """Retarget a frozen policy record at another call shape's op/mech triple."""
    return {
        **frozen,
        "operation": operation,
        "mechanism": mechanism,
        "spec_ref": f"PKCS#11 v3.2 · {operation} · {mechanism}",
    }


@pytest.mark.parametrize(("shape", "operation", "mechanism"), _POLICY_SHAPES)
def test_policy_consumer_accept_arm_byte_identical(
    shape: str, operation: str, mechanism: str
) -> None:
    record = _record_policy_negative_rv(
        int(CKR_OK), operation=operation, mechanism=mechanism, label=_LABEL
    )
    assert record is not None
    assert asdict(record) == _policy_shape_expected(_FROZEN_POLICY_OK, operation, mechanism)
    assert C.get_records() == [record]


@pytest.mark.parametrize(("shape", "operation", "mechanism"), _POLICY_SHAPES)
def test_policy_consumer_expected_arm_returns_none(
    shape: str, operation: str, mechanism: str
) -> None:
    assert (
        _record_policy_negative_rv(
            int(CKR_KEY_FUNCTION_NOT_PERMITTED),
            operation=operation,
            mechanism=mechanism,
            label=_LABEL,
        )
        is None
    )
    assert C.get_records() == []


@pytest.mark.parametrize(("shape", "operation", "mechanism"), _POLICY_SHAPES)
def test_policy_consumer_reject_arms_byte_identical(
    shape: str, operation: str, mechanism: str
) -> None:
    clean = _record_policy_negative_rv(
        int(CKR_FUNCTION_FAILED), operation=operation, mechanism=mechanism, label=_LABEL
    )
    assert clean is not None
    assert asdict(clean) == _policy_shape_expected(_FROZEN_POLICY_CLEAN, operation, mechanism)
    vendor = _record_policy_negative_rv(
        _VENDOR_RV, operation=operation, mechanism=mechanism, label=_LABEL
    )
    assert vendor is not None
    assert vendor.kind == "policy"
    assert asdict(vendor) == _policy_shape_expected(_FROZEN_POLICY_VENDOR, operation, mechanism)
    undefined = _record_policy_negative_rv(
        _UNDEFINED_RV, operation=operation, mechanism=mechanism, label=_LABEL
    )
    assert undefined is not None
    assert asdict(undefined) == _policy_shape_expected(
        _FROZEN_POLICY_UNDEFINED, operation, mechanism
    )
    assert C.get_records() == [clean, vendor, undefined]


def test_policy_consumer_immediate_terminal_reuses_emitted_record() -> None:
    """The immediate path raises from the already-emitted record (no double emit)."""
    with pytest.raises(Failed):
        _classify_policy_negative_rv(
            int(CKR_OK),
            operation="C_EncryptInit",
            mechanism="CKM_AES_ECB",
            label=_LABEL,
        )
    [record] = C.get_records()
    assert record.reason == "accepted_invalid"
    assert record.kind == "policy"


def test_policy_consumer_immediate_expected_pass_emits_nothing() -> None:
    _classify_policy_negative_rv(
        int(CKR_KEY_FUNCTION_NOT_PERMITTED),
        operation="C_EncryptInit",
        mechanism="CKM_AES_ECB",
        label=_LABEL,
    )
    assert C.get_records() == []


# ---------------------------------------------------------------------------
# Exactly-once emission + terminal selection with siblings present
# ---------------------------------------------------------------------------


def test_raising_form_emits_exactly_once() -> None:
    with pytest.raises(Failed):
        classify_negative_rv(int(CKR_OK), _EXPECTED, label=_LABEL)
    assert len(C.get_records()) == 1


def test_record_then_raise_reuses_record_without_double_emit() -> None:
    record = _negative_rv_record(int(CKR_OK), _EXPECTED, label=_LABEL)
    assert record is not None
    with pytest.raises(Failed) as excinfo:
        C.raise_for_record(record)
    assert excinfo.value._pkcs11_check_classification is record
    assert C.get_records() == [record]


def _canonical_pick(records: list[C.Classification]) -> C.Classification:
    """Inline fail > xfail > pass selection (kept free of the R5 helper)."""
    rank = {"pass": 0, "xfail": 1, "fail": 2}
    return max(records, key=lambda record: rank[record.outcome])


def test_deferred_policy_record_wins_terminal_over_sibling_xfail() -> None:
    policy = _record_policy_negative_rv(
        _UNDEFINED_RV,
        operation="C_EncapsulateKey",
        mechanism="CKM_ML_KEM",
        label="policy leg",
    )
    sibling = C.record_as(
        "nonspec_reject",
        kind="policy",
        label="sibling leg",
        operation="C_EncapsulateKey",
        mechanism="CKM_ML_KEM",
    )
    retained = [record for record in (policy, sibling) if record is not None]
    assert len(retained) == 2
    with pytest.raises(Failed) as excinfo:
        C.raise_for_record(_canonical_pick(retained))
    assert excinfo.value._pkcs11_check_classification is policy
    assert C.get_records() == retained


def test_deferred_policy_xfail_yields_terminal_to_sibling_fail() -> None:
    policy = _record_policy_negative_rv(
        _VENDOR_RV,
        operation="C_DecapsulateKey",
        mechanism="CKM_ML_KEM",
        label="policy leg",
    )
    sibling = C.record_as(
        "wrong_result",
        kind="crypto",
        label="sibling leg",
        operation="C_DecapsulateKey",
        mechanism="CKM_ML_KEM",
    )
    retained = [record for record in (policy, sibling) if record is not None]
    with pytest.raises(Failed) as excinfo:
        C.raise_for_record(_canonical_pick(retained))
    assert excinfo.value._pkcs11_check_classification is sibling
    assert C.get_records() == retained


# ---------------------------------------------------------------------------
# Bounded ckr/ migration: exact op fill + derived spec_ref only
# ---------------------------------------------------------------------------


def _static_text(node: ast.AST) -> str | None:
    """Best-effort static text of a label expression (constants + f-string parts)."""
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    if isinstance(node, ast.JoinedStr):
        parts = [value.value for value in node.values if isinstance(value, ast.Constant)]
        text = "".join(part for part in parts if isinstance(part, str))
        return text or None
    return None


def _call_operations_by_label(path: Path) -> dict[str, str | None]:
    """Map each classify_negative_rv label in a file to its operation kwarg."""
    tree = ast.parse(path.read_text(encoding="utf-8"))
    found: dict[str, str | None] = {}
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        target = node.func
        name = target.attr if isinstance(target, ast.Attribute) else getattr(target, "id", "")
        if name != "classify_negative_rv":
            continue
        label: str | None = None
        operation: str | None = None
        for keyword in node.keywords:
            if keyword.arg == "label":
                label = _static_text(keyword.value)
            if keyword.arg == "operation" and isinstance(keyword.value, ast.Constant):
                operation = keyword.value.value
        if isinstance(label, str):
            found[label] = operation
    return found


def test_bounded_ckr_sites_carry_exact_operation_fill() -> None:
    root = Path(negative_rv_helpers.__file__).resolve().parent
    by_file: dict[str, dict[str, str | None]] = {}
    for relative, _label, _operation in _MIGRATED_CKR_SITES:
        by_file.setdefault(relative, _call_operations_by_label(root / relative))
    for relative, label, operation in _MIGRATED_CKR_SITES:
        calls = by_file[relative]
        matches = [passed for call_label, passed in calls.items() if label in call_label]
        assert matches, f"{relative}: no classify_negative_rv call labeled {label!r}"
        assert matches == [operation], (
            f"{relative} {label!r}: expected operation={operation!r}, got {matches!r}"
        )


@pytest.mark.parametrize(
    "operation",
    [
        "C_SeedRandom",
        "C_GenerateRandom",
        "C_Login",
        "C_SetOperationState",
        "C_GetMechanismInfo",
    ],
)
def test_operation_fill_changes_only_operation_and_spec_ref(operation: str) -> None:
    """Filling operation must not move any summary text (blocking delta)."""
    for rv in (int(CKR_OK), int(CKR_FUNCTION_FAILED), _VENDOR_RV, _UNDEFINED_RV):
        C.clear()
        with pytest.raises((Failed, pytest.xfail.Exception)):
            classify_negative_rv(rv, _EXPECTED, label=_LABEL)
        [plain] = C.get_records()
        C.clear()
        with pytest.raises((Failed, pytest.xfail.Exception)):
            classify_negative_rv(rv, _EXPECTED, label=_LABEL, operation=operation)
        [filled] = C.get_records()
        assert filled.operation == operation
        assert filled.spec_ref == f"PKCS#11 v3.2 · {operation}"
        assert filled.summary == plain.summary
        rest_filled = asdict(filled)
        rest_plain = asdict(plain)
        for key in ("operation", "spec_ref"):
            del rest_filled[key]
            del rest_plain[key]
        assert rest_filled == rest_plain
