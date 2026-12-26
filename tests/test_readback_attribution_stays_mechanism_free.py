"""Readback-attribution behavior: the 28 mechanism-free readback sites.

Each test drives a real production helper (or a real test method with its
provider edge stubbed) with an *active* stale mechanism installed, then
asserts the emitted ``C_GetAttributeValue`` record carries ``mechanism=None``
and the bare readback ``spec_ref``. Setting the stale mechanism first is
required, not decorative: ``classification.clear()`` already zeroes the
active mechanism, so ``record.mechanism is None`` would hold trivially even
for a site that forgot ``inherit_mechanism=False`` if nothing were active to
inherit. Flipping any site's flag to ``inherit_mechanism=True`` (with the
stale mechanism installed) turns exactly its test red with the record
inheriting ``CKM_STALE``; the per-site mutation proof lives in the 0.3.7
tranche record, not here.

These tests replace the static structural pins the readback-attribution
inventory used to assert over the same 28 sites (one
``_provisioning._attribute_refusal`` + one
``test_attribute_defaults._read_attr`` + twelve
``test_attribute_invariants`` + seven ``test_object_visibility`` + seven
``test_sensitivity`` sites, all ``SAFE_MECHANISM_FREE_READBACK``). Accepted
loss versus the old engine: executed-paths-only coverage — the static
engine additionally pinned shapes on paths no fake reaches.
"""

from __future__ import annotations

import ctypes
from collections.abc import Callable
from types import ModuleType, SimpleNamespace
from typing import Any

import pytest

from pkcs11_check import classification as C  # noqa: N812 - existing classification convention
from pkcs11_check.raw.rv import CkrAssertionError
from pkcs11_check.raw.types_std import (
    CK_ATTRIBUTE,
    CK_ULONG,
    CKA_KEY_GEN_MECHANISM,
    CKA_LABEL,
    CKA_LOCAL,
    CKA_SENSITIVE,
    CKA_TOKEN,
    CKA_VALUE,
    CKR_ATTRIBUTE_SENSITIVE,
    CKR_ATTRIBUTE_TYPE_INVALID,
    CKR_GENERAL_ERROR,
    CKR_OK,
    CKR_USER_NOT_LOGGED_IN,
)
from pkcs11_check.testcases import _provisioning
from pkcs11_check.testcases import test_attribute_defaults as _defaults
from pkcs11_check.testcases import test_attribute_invariants as _invariants
from pkcs11_check.testcases import test_object_visibility as _visibility
from pkcs11_check.testcases import test_sensitivity as _sensitivity
from pkcs11_check.testcases._attribute_values import MISSING_ATTRIBUTE

_STALE_MECHANISM = "CKM_STALE"
_BARE_C_GET_ATTRIBUTE_VALUE = "PKCS#11 v3.2 · C_GetAttributeValue"
_OUTCOME_EXCEPTIONS = (pytest.fail.Exception, pytest.xfail.Exception)


@pytest.fixture(autouse=True)
def _isolated() -> Any:
    C.clear()
    yield
    C.clear()


def _drive_with_stale_mechanism(emitter: Callable[[], None]) -> list[C.Classification]:
    """Run *emitter*, catching its verdict, and return what it recorded.

    The stale mechanism must be observably installed first: without it the
    ``mechanism is None`` assertions below would pass vacuously.
    """
    C.clear()
    C.set_mechanism(_STALE_MECHANISM, operation="C_Stale")
    assert C._active_mechanism == _STALE_MECHANISM, "stale mechanism not installed (vacuous)"
    try:
        emitter()
    except _OUTCOME_EXCEPTIONS:
        pass
    records = C.get_records()
    C.clear()
    return records


def _assert_bare_mechanism_free_readback(
    record: C.Classification, *, reason: str | None = None
) -> None:
    assert record.mechanism is None
    assert record.operation == "C_GetAttributeValue"
    assert record.spec_ref == _BARE_C_GET_ATTRIBUTE_VALUE
    if reason is not None:
        assert record.reason == reason


def _stub_module(monkeypatch: pytest.MonkeyPatch, module: ModuleType, **stubs: Any) -> None:
    for name, replacement in stubs.items():
        monkeypatch.setattr(module, name, replacement)


def test_provisioning_attribute_refusal_ignores_active_mechanism() -> None:
    """S01: ``_provisioning._attribute_refusal`` stays mechanism-free."""

    def _emit() -> None:
        exc = CkrAssertionError("probe refusal", CKR_ATTRIBUTE_SENSITIVE)
        _provisioning._attribute_refusal(exc, "probe readback", fresh=False)

    (record,) = _drive_with_stale_mechanism(_emit)
    _assert_bare_mechanism_free_readback(record, reason="not_operational")


def test_attribute_default_readback_ignores_active_mechanism(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """S02: ``test_attribute_defaults._read_attr`` stays mechanism-free."""

    def _raise_type_invalid(*args: Any, **kwargs: Any) -> Any:
        raise CkrAssertionError("probe", CKR_ATTRIBUTE_TYPE_INVALID)

    _stub_module(monkeypatch, _defaults, read_attributes=_raise_type_invalid)
    records = _drive_with_stale_mechanism(
        lambda: _defaults._read_attr(object(), 1, 7, int(CKA_TOKEN))
    )
    assert len(records) == 1
    _assert_bare_mechanism_free_readback(records[0], reason="honest_deviation")


def test_imported_key_local_flag_readback_ignores_active_mechanism(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """S03: the imported-key CKA_LOCAL readback stays mechanism-free."""

    _stub_module(
        monkeypatch,
        _invariants,
        import_secret_key=lambda *a, **k: 7,
        read_attributes=lambda *a, **k: {int(CKA_LOCAL): 1},
        _read_ulong_attr_state=lambda *a, **k: ("unavailable", None),
        destroy_quietly=lambda *a, **k: None,
    )
    session = SimpleNamespace(raw=object(), sh=1)
    records = _drive_with_stale_mechanism(
        lambda: (
            _invariants.TestDerivedAttributeInvariants().test_imported_aes_key_reports_not_local_no_key_gen_mechanism(
                session
            )
        )
    )
    assert len(records) == 1
    assert "malformed CK_BBOOL" in (records[0].summary or "")
    _assert_bare_mechanism_free_readback(records[0], reason="wrong_result")


_ORIGIN_INVARIANT_ARMS = [
    # (id, kwargs, reason): one entry per record_as arm (S04-S10).
    (
        "absent-local-unavailable-mechanism",
        {
            "local_present": False,
            "local_value": False,
            "mechanism_state": "unavailable",
            "mechanism_value": None,
        },
        "honest_deviation",
    ),
    (
        "present-local-unavailable-mechanism",
        {
            "local_present": True,
            "local_value": 1,
            "mechanism_state": "unavailable",
            "mechanism_value": None,
        },
        "wrong_result",
    ),
    (
        "true-local-unavailable-mechanism",
        {
            "local_present": True,
            "local_value": True,
            "mechanism_state": "unavailable",
            "mechanism_value": None,
        },
        "self_contradiction",
    ),
    (
        "absent-local-unsupported-mechanism",
        {
            "local_present": False,
            "local_value": MISSING_ATTRIBUTE,
            "mechanism_state": "unsupported",
            "mechanism_value": None,
        },
        "honest_deviation",
    ),
    (
        "absent-local-present-mechanism",
        {
            "local_present": False,
            "local_value": MISSING_ATTRIBUTE,
            "mechanism_state": "present",
            "mechanism_value": "x",
        },
        "wrong_result",
    ),
    (
        "absent-local-known-mechanism-value",
        {
            "local_present": False,
            "local_value": MISSING_ATTRIBUTE,
            "mechanism_state": "present",
            "mechanism_value": 0x1082,
        },
        "self_contradiction",
    ),
    (
        "absent-local-bogus-mechanism",
        {
            "local_present": False,
            "local_value": MISSING_ATTRIBUTE,
            "mechanism_state": "bogus",
            "mechanism_value": None,
        },
        "self_contradiction",
    ),
]


@pytest.mark.parametrize(
    "kwargs,reason",
    [(kwargs, reason) for _, kwargs, reason in _ORIGIN_INVARIANT_ARMS],
    ids=[arm_id for arm_id, _, _ in _ORIGIN_INVARIANT_ARMS],
)
def test_imported_key_origin_invariant_arm_ignores_active_mechanism(
    kwargs: dict[str, Any], reason: str
) -> None:
    """S04-S10: each imported-key origin arm stays mechanism-free."""

    def _emit() -> None:
        _invariants._classify_imported_key_origin_invariant(label="probe", **kwargs)

    (record,) = _drive_with_stale_mechanism(_emit)
    _assert_bare_mechanism_free_readback(record, reason=reason)


class _ScriptedRaw:
    """Fake raw module answering C_GetAttributeValue from a script.

    Each entry is an ``(rv, ulValueLen)`` pair; a non-``None`` length is
    written back through the byref'd struct exactly as a real module would
    fill the caller buffer.
    """

    def __init__(self, script: list[tuple[int, int | None]]) -> None:
        self._script = list(script)
        self.calls = 0

    def C_GetAttributeValue(  # noqa: N802 - fake mirrors the PKCS#11 entry point
        self, session: int, handle: int, attr_ptr: Any, count: int
    ) -> int:
        rv, ulen = self._script[self.calls]
        self.calls += 1
        if ulen is not None:
            ptr = ctypes.cast(attr_ptr, ctypes.POINTER(CK_ATTRIBUTE))
            ptr.contents.ulValueLen = ulen
        return rv


_ULONG_STATE_PROBES = [
    # (id, script, reason): one entry per xfail_as/fail_as arm (S11-S14).
    ("first-probe-error", [(CKR_GENERAL_ERROR, None)], "not_operational"),
    ("missing-length", [(CKR_OK, None)], "wrong_result"),
    (
        "second-probe-error",
        [(CKR_OK, ctypes.sizeof(CK_ULONG)), (CKR_GENERAL_ERROR, None)],
        "not_operational",
    ),
    (
        "short-length",
        # Literal 1: short on every width (never equals sizeof(CK_ULONG)),
        # unlike the old hardcoded 4, which is exact-width on LLP64
        # Windows and took the no-record path. Spelled as a literal (not
        # sizeof(CK_ULONG) - 1) because the S2 width guard forbids local
        # sizeof-minus-one recomputes; same precedent as the malformed
        # lengths in test_attribute_invariants_runtime_classification.py.
        [(CKR_OK, ctypes.sizeof(CK_ULONG)), (CKR_OK, 1)],
        "wrong_result",
    ),
]


@pytest.mark.parametrize(
    "script,reason",
    [(script, reason) for _, script, reason in _ULONG_STATE_PROBES],
    ids=[probe_id for probe_id, _, _ in _ULONG_STATE_PROBES],
)
def test_ulong_attribute_state_read_ignores_active_mechanism(
    script: list[tuple[int, int | None]], reason: str
) -> None:
    """S11-S14: each ulong state probe stays mechanism-free."""

    def _emit() -> None:
        _invariants._read_ulong_attr_state(_ScriptedRaw(script), 1, 7, int(CKA_KEY_GEN_MECHANISM))

    (record,) = _drive_with_stale_mechanism(_emit)
    _assert_bare_mechanism_free_readback(record, reason=reason)


_VISIBILITY_STUBS: dict[str, Any] = {
    "skip_if_token_write_protected": lambda *a, **k: None,
    "get_pin_bytes": lambda cfg: b"pin",
    "new_object_label": lambda: "FIXED-LABEL",
    "_open_rw_session": lambda *a, **k: 11,
    "_open_ro_session": lambda *a, **k: 12,
    "_create_data_obj": lambda *a, **k: 7,
    "close_session_quietly": lambda *a, **k: None,
    "_find_data_by_label": lambda *a, **k: [7],
    "find_objects_if_offered": lambda *a, **k: [7],
    "destroy_quietly": lambda *a, **k: None,
    "destroy_labeled": lambda *a, **k: [],
}

_VISIBILITY_READBACKS = [
    # (id, class, method, read dict, label fragment): S15-S21. The read dict
    # holds a WRONG value so the mismatch (emission) branch fires; S19/S20
    # share one method and differ only in which attribute mismatches.
    (
        "private-visible-after-login",
        "TestPrivateVisibility",
        "test_private_object_visible_after_login",
        {int(CKA_VALUE): b"WRONG"},
        "private CKA_VALUE readback after login",
    ),
    (
        "public-visible-without-login",
        "TestPrivateVisibility",
        "test_public_object_visible_without_login",
        {int(CKA_VALUE): b"WRONG"},
        "public CKA_VALUE readback in public session",
    ),
    (
        "session-cross-visible",
        "TestSessionObjectCrossVisibility",
        "test_session_object_visible_in_concurrent_session",
        {int(CKA_VALUE): b"WRONG"},
        "session object CKA_VALUE in concurrent session",
    ),
    (
        "token-survives-session",
        "TestTokenObjectPersistence",
        "test_token_data_object_survives_session",
        {int(CKA_VALUE): b"WRONG"},
        "preserved across sessions (token)",
    ),
    (
        "token-label-preserved",
        "TestTokenObjectPersistence",
        "test_token_object_value_preserved",
        {int(CKA_LABEL): "WRONG_LABEL", int(CKA_VALUE): b"data-integrity-check-12345"},
        "CKA_LABEL preserved across sessions",
    ),
    (
        "token-value-preserved",
        "TestTokenObjectPersistence",
        "test_token_object_value_preserved",
        {int(CKA_LABEL): "FIXED-LABEL", int(CKA_VALUE): b"WRONG"},
        "CKA_VALUE preserved across sessions",
    ),
    (
        "private-token-persists-with-login",
        "TestTokenPrivateInteraction",
        "test_private_token_obj_persists_with_login",
        {int(CKA_VALUE): b"WRONG"},
        "private token CKA_VALUE readback in new session",
    ),
]


@pytest.mark.parametrize(
    "class_name,method_name,read_dict,label_fragment",
    [(cls, meth, rd, frag) for _, cls, meth, rd, frag in _VISIBILITY_READBACKS],
    ids=[case_id for case_id, _, _, _, _ in _VISIBILITY_READBACKS],
)
def test_object_visibility_readback_ignores_active_mechanism(
    monkeypatch: pytest.MonkeyPatch,
    class_name: str,
    method_name: str,
    read_dict: dict[int, Any],
    label_fragment: str,
) -> None:
    """S15-S21: each visibility readback stays mechanism-free."""
    _stub_module(monkeypatch, _visibility, **_VISIBILITY_STUBS)
    _stub_module(monkeypatch, _visibility, read_attributes=lambda *a, **k: dict(read_dict))
    raw = SimpleNamespace(
        C_Logout=lambda _session: int(CKR_USER_NOT_LOGGED_IN), C_Login=lambda *_a: int(CKR_OK)
    )
    session = SimpleNamespace(raw=raw, sh=1, slot_id=0)

    def _emit() -> None:
        method = getattr(getattr(_visibility, class_name)(), method_name)
        method(session, object())

    (record,) = _drive_with_stale_mechanism(_emit)
    assert label_fragment in record.label
    _assert_bare_mechanism_free_readback(record, reason="wrong_result")


class _MixedTemplateRaw:
    """Fake raw module whose C_GetAttributeValue always succeeds."""

    def C_GetAttributeValue(  # noqa: N802 - fake mirrors the PKCS#11 entry point
        self, session: int, handle: int, attr: Any, count: int
    ) -> int:
        return CKR_OK


def test_mixed_sensitive_template_claim_ignores_active_mechanism(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """S22: the mixed-template CKA_SENSITIVE claim stays mechanism-free.

    CKA_SENSITIVE=False skips the sensitive-row oracle and fires this site;
    the safe-row oracle also fires as an unmutated control.
    """
    _stub_module(
        monkeypatch,
        _sensitivity,
        import_secret_key=lambda *a, **k: 7,
        read_attributes=lambda *a, **k: {int(CKA_SENSITIVE): False},
        _record_bool_readback=lambda *a, **k: None,
        destroy_quietly=lambda *a, **k: None,
    )
    session = SimpleNamespace(raw=_MixedTemplateRaw(), sh=1)
    records = _drive_with_stale_mechanism(
        lambda: (
            _sensitivity.TestSensitiveKeyValue().test_get_attribute_value_mixed_sensitive_template_continues(
                session
            )
        )
    )
    claim = [
        record
        for record in records
        if record.label == "mixed C_GetAttributeValue CKA_SENSITIVE claim"
    ]
    assert len(claim) == 1
    _assert_bare_mechanism_free_readback(claim[0], reason="honest_deviation")


@pytest.mark.parametrize(
    "rv,reason",
    [(CKR_OK, "accepted_invalid"), (CKR_GENERAL_ERROR, "nonspec_reject")],
    ids=["unexpected-ok", "general-error"],
)
def test_sensitive_probe_verdict_ignores_active_mechanism(rv: int, reason: str) -> None:
    """S23-S24: each sensitive-probe verdict stays mechanism-free."""

    def _emit() -> None:
        _sensitivity._classify_get_attribute_rv(
            rv, (CKR_ATTRIBUTE_SENSITIVE,), label="probe", kind="policy"
        )

    (record,) = _drive_with_stale_mechanism(_emit)
    _assert_bare_mechanism_free_readback(record, reason=reason)


@pytest.mark.parametrize(
    "attr,label_buffer,label",
    [
        ([None, SimpleNamespace(ulValueLen=999)], b"buf", b"abc"),
        ([None, SimpleNamespace(ulValueLen=3)], bytearray(b"XYZ"), b"abc"),
    ],
    ids=["length-mismatch", "value-mismatch"],
)
def test_mixed_safe_row_record_ignores_active_mechanism(
    attr: list[Any], label_buffer: Any, label: bytes
) -> None:
    """S25-S26: each mixed safe-row record stays mechanism-free."""
    box: list[C.Classification] = []

    def _emit() -> None:
        _sensitivity._record_mixed_safe_row(list(attr), label_buffer, label, rv=CKR_OK, records=box)

    (record,) = _drive_with_stale_mechanism(_emit)
    assert record is box[0]
    _assert_bare_mechanism_free_readback(record, reason="wrong_result")


def test_mixed_sensitive_row_record_ignores_active_mechanism() -> None:
    """S27: the mixed sensitive-row record stays mechanism-free."""
    box: list[C.Classification] = []

    def _emit() -> None:
        _sensitivity._record_mixed_sensitive_row(
            [SimpleNamespace(ulValueLen=5)], rv=CKR_OK, records=box
        )

    (record,) = _drive_with_stale_mechanism(_emit)
    assert record is box[0]
    _assert_bare_mechanism_free_readback(record, reason="wrong_result")


def test_sensitive_value_leak_record_ignores_active_mechanism() -> None:
    """S28: the sensitive-value leak record stays mechanism-free."""
    box: list[C.Classification] = []

    def _emit() -> None:
        _sensitivity._record_sensitive_value_leak(
            rv=CKR_OK, fragment=(0, 2), observed=b"0123456789", records=box
        )

    (record,) = _drive_with_stale_mechanism(_emit)
    assert record is box[0]
    _assert_bare_mechanism_free_readback(record, reason="self_contradiction")
