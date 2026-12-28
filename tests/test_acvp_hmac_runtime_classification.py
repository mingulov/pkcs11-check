"""Regression tests for ACVP HMAC runtime-result classification."""

from __future__ import annotations

import importlib.util
from pathlib import Path
from types import ModuleType, SimpleNamespace
from typing import Any

import pytest

from pkcs11_check import classification as C  # noqa: N812
from pkcs11_check._vector_effect import VectorCase
from pkcs11_check.raw import types_std as ck
from pkcs11_check.raw.rv import CkrAssertionError
from pkcs11_check.raw.types_std import (
    CKK_GENERIC_SECRET,
    CKK_SHA256_HMAC,
    CKM_SHA256_HMAC,
    CKR_GENERAL_ERROR,
    CKR_KEY_SIZE_RANGE,
    CKR_TEMPLATE_INCOMPLETE,
)
from pkcs11_check.testcases.acvp import acvp_loader

# Classification records are cleared automatically by tests/conftest.py's
# autouse `_isolate_meta_test_classifications` fixture, which also detaches the
# live report hook so this helper-level record does not rewrite this file's own
# meta-test result.


@pytest.fixture
def hmac(monkeypatch: pytest.MonkeyPatch) -> ModuleType:
    """Exercise the real declaration without importing an optional vector corpus."""
    monkeypatch.setattr(acvp_loader, "ACVP_AVAILABLE", True)
    monkeypatch.setattr(acvp_loader, "load_acvp_vectors", lambda _name: [])
    path = Path(acvp_loader.__file__).with_name("test_acvp_hmac.py")
    spec = importlib.util.spec_from_file_location("hmac_runtime_fixture", path)
    assert spec and spec.loader
    leaf = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(leaf)
    return leaf


class _HmacSession:
    raw = object()
    sh = 1


def _hmac_vec() -> dict[str, Any]:
    return {
        "key_type": int(CKK_SHA256_HMAC),
        "mechanism": int(CKM_SHA256_HMAC),
        "mech_display": "SHA256_HMAC",
        "key": b"k",
        "msg": b"message",
    }


def test_advertised_hmac_runtime_general_error_is_xfail(
    monkeypatch: pytest.MonkeyPatch,
    hmac: ModuleType,
) -> None:
    """Keep the typed terminal XFAIL and never replace it with a second key attempt."""
    imported = []

    def provision(_rs: Any, key_type: int, *_args: Any, **_kwargs: Any) -> int:
        imported.append(key_type)
        return 1

    def _sign_general_error(*_args: Any, **_kwargs: Any) -> bytes:
        raise CkrAssertionError(
            "Unexpected CK_RV CKR_GENERAL_ERROR", int(CKR_GENERAL_ERROR), "C_Sign"
        )

    monkeypatch.setattr(hmac, "import_secret_key_negotiated", provision)
    monkeypatch.setattr(hmac, "sign_single", _sign_general_error)
    monkeypatch.setattr(hmac, "destroy_quietly", lambda *_args: None)

    with pytest.raises(
        pytest.xfail.Exception, match="C_Sign for .* returned CKR_GENERAL_ERROR: a CKK_.* key of"
    ):
        hmac._sign_hmac_with_key_fallback(_HmacSession(), _hmac_vec())

    (record,) = C.get_records()
    assert (record.reason, record.outcome, record.severity, record.kind) == (
        "not_operational",
        "xfail",
        "LOW",
        "crypto",
    )
    assert record.label == "SHA256_HMAC:sign"
    assert record.operation == "C_Sign" and record.actual_ckr == "CKR_GENERAL_ERROR"
    assert record.expected_ckr == ["CKR_OK"]
    assert record.detail == {"key_type": int(CKK_SHA256_HMAC), "reported_operation": "C_Sign"}
    assert imported == [int(CKK_SHA256_HMAC)]


@pytest.mark.parametrize(
    ("typed", "fallback", "rv"),
    [
        ("setup", "setup", CKR_TEMPLATE_INCOMPLETE),
        ("sign", "sign", CKR_KEY_SIZE_RANGE),
        ("setup", "sign", CKR_KEY_SIZE_RANGE),
        ("sign", "setup", CKR_KEY_SIZE_RANGE),
    ],
)
def test_hmac_rejection_is_attributed_to_the_observed_phase(
    monkeypatch: pytest.MonkeyPatch, hmac: ModuleType, typed: str, fallback: str, rv: int
) -> None:
    """The same CKR can occur at either boundary; the result code isn't the phase."""
    case = VectorCase()
    phases = {int(CKK_SHA256_HMAC): typed, int(CKK_GENERIC_SECRET): fallback}
    trace: list[tuple[str, int]] = []

    def reject(where: str, kind: int) -> None:
        trace.append((where, kind))
        if phases[kind] == where:
            raise CkrAssertionError(
                f"{where} rejection", int(rv), "C_SignInit" if where == "sign" else "C_CreateObject"
            )

    def prepare(_session: Any, kind: int, *_args: Any, **_kwargs: Any) -> int:
        reject("setup", kind)
        return kind

    def sign(_raw: Any, _sh: int, kind: int, *_args: Any) -> bytes:
        reject("sign", kind)
        raise AssertionError("all accepted preparations must reach a rejected operation")

    session = SimpleNamespace(
        raw=SimpleNamespace(C_CreateObject=lambda *_: int(CKR_TEMPLATE_INCOMPLETE)),
        sh=1,
        has_mechanism=lambda name: name == "SHA256_HMAC",
    )
    monkeypatch.setattr(hmac, "import_secret_key_negotiated", prepare)
    monkeypatch.setattr(hmac, "sign_single", sign)
    monkeypatch.setattr(hmac, "destroy_quietly", lambda _raw, _sh, k: trace.append(("close", k)))
    vec = dict(_hmac_vec(), _source="generated", _vector_id="tcId=42")
    node = SimpleNamespace(user_properties=[])
    request = SimpleNamespace(node=node)
    with pytest.raises(pytest.xfail.Exception):
        hmac.test_acvp_hmac(session, "generated-tc42", vec, case, request)

    assert trace == [
        (step, k)
        for k, phase in phases.items()
        for step in (["setup"] if phase == "setup" else ["setup", "sign", "close"])
    ]
    attempted = "sign" in phases.values()
    assert case.stage == ("attempted" if attempted else "preparing")
    assert case.reason is None
    (record,) = C.get_records()
    assert (record.reason, record.outcome) == ("not_operational", "xfail")
    assert (record.source, record.vector_id) == ("generated", "tcId=42")
    assert record.operation == ("C_SignInit" if fallback == "sign" else "C_CreateObject")
    assert record.label == ("SHA256_HMAC:sign" if fallback == "sign" else "SHA256_HMAC:import")
    assert record.actual_ckr == hmac.ckr_name(rv)
    ((name, receipt),) = node.user_properties
    assert name == "pkcs11_acvp_hmac_key_negotiation_v1"
    assert receipt == {
        "schema": 1,
        "vector_id": "generated-tc42",
        "refused_attempts": [
            {
                "operation": "C_SignInit" if typed == "sign" else "C_CreateObject",
                "key_type": int(CKK_SHA256_HMAC),
                "ckr": hmac.ckr_name(rv),
            }
        ],
    }


@pytest.mark.parametrize("rejected", ["setup", "sign", None])
def test_successful_hmac_fallback_observes_first_operation_once(
    monkeypatch: pytest.MonkeyPatch, hmac: ModuleType, rejected: str | None
) -> None:
    typed, generic = int(CKK_SHA256_HMAC), int(CKK_GENERIC_SECRET)
    trace: list[tuple[str, int]] = []

    def step(phase: str, kind: int) -> None:
        trace.append((phase, kind))
        if kind == typed and phase == rejected:
            raise CkrAssertionError(
                "synthetic rejection",
                int(CKR_KEY_SIZE_RANGE),
                "C_SignInit" if phase == "sign" else "C_CreateObject",
            )

    def prepare(_session: Any, kind: int, *_args: Any, **_kwargs: Any) -> int:
        step("setup", kind)
        return kind

    def sign(_raw: Any, _sh: int, kind: int, *_args: Any) -> bytes:
        step("sign", kind)
        return b"answer"

    monkeypatch.setattr(hmac, "import_secret_key_negotiated", prepare)
    monkeypatch.setattr(hmac, "sign_single", sign)
    monkeypatch.setattr(hmac, "destroy_quietly", lambda _raw, _sh, k: step("close", k))
    answer = hmac._sign_hmac_with_key_fallback(
        _HmacSession(), _hmac_vec(), on_first_attempt=lambda: step("first", 0)
    )
    assert answer == b"answer"
    if rejected == "setup":
        assert trace == [
            ("setup", typed),
            ("setup", generic),
            ("first", 0),
            ("sign", generic),
            ("close", generic),
        ]
    else:
        expected = [("setup", typed), ("first", 0), ("sign", typed), ("close", typed)]
        if rejected == "sign":
            expected.extend([("setup", generic), ("sign", generic), ("close", generic)])
        assert trace == expected
    assert not C.get_records()


@pytest.mark.parametrize("where", ["setup", "sign"])
def test_hmac_unexpected_error_is_never_an_expected_rejection(
    monkeypatch: pytest.MonkeyPatch, hmac: ModuleType, where: str
) -> None:
    def unexpected(*_args: Any, **_kwargs: Any) -> None:
        raise AssertionError("unrecognized failure")

    close: list[int] = []
    monkeypatch.setattr(
        hmac,
        "import_secret_key_negotiated",
        unexpected if where == "setup" else lambda *_a, **_kw: 7,
    )
    monkeypatch.setattr(hmac, "sign_single", unexpected)
    monkeypatch.setattr(hmac, "destroy_quietly", lambda _raw, _sh, k: close.append(k))
    with pytest.raises(AssertionError, match="unrecognized failure"):
        hmac._sign_hmac_with_key_fallback(_HmacSession(), _hmac_vec())
    assert close == ([] if where == "setup" else [7])
    assert not C.get_records()


@pytest.mark.parametrize(
    ("phase", "ckr", "permitted"),
    [
        ("C_Sign", ck.CKR_DEVICE_ERROR, False),
        ("C_Sign", ck.CKR_FUNCTION_FAILED, False),
        ("C_Sign", ck.CKR_GENERAL_ERROR, False),
        ("C_SignInit", ck.CKR_GENERAL_ERROR, False),
        ("C_CreateObject", ck.CKR_GENERAL_ERROR, False),
        ("C_SignInit", ck.CKR_KEY_TYPE_INCONSISTENT, True),
        ("C_CreateObject", ck.CKR_TEMPLATE_INCONSISTENT, True),
    ],
)
def test_acvp_hmac_retries_only_proved_clean_key_shape(
    monkeypatch: pytest.MonkeyPatch, hmac: ModuleType, phase: str, ckr: int, permitted: bool
) -> None:
    trace: list[tuple[str] | tuple[str, int]] = []
    rs = SimpleNamespace(raw=object(), sh=17)
    vector = {
        "key_type": ck.CKK_SHA256_HMAC,
        "key": b"test fixture",
        "msg": b"fixed positive input",
        "mech_display": "SHA256_HMAC",
        "mechanism": ck.CKM_SHA256_HMAC,
        "_source": "positive-fixture",
        "_vector_id": "tcId=17",
    }

    def refuse(stage: str, handle: int) -> None:
        if handle == 4 and phase == stage:
            raise CkrAssertionError("inert fixture return", int(ckr), stage)

    def import_key(active: Any, kind: int, key: bytes, **kw: Any) -> int:
        assert active is rs and key == vector["key"]
        assert kw["attrs"][ck.CKA_SIGN] is True
        handle = 4 if kind == ck.CKK_SHA256_HMAC else 5
        trace.append(("import", handle))
        refuse("C_CreateObject", handle)
        return handle

    def sign(raw: Any, sh: int, key: int, mechanism: int, data: bytes) -> bytes:
        assert raw is rs.raw and sh == 17
        assert mechanism == vector["mechanism"] and data == vector["msg"]
        trace.append(("sign", key))
        refuse(phase if phase.startswith("C_Sign") else "C_Sign", key)
        return b"fixture-correct-tag"

    monkeypatch.setattr(hmac, "import_secret_key_negotiated", import_key)
    monkeypatch.setattr(hmac, "sign_single", sign)
    monkeypatch.setattr(
        hmac, "destroy_quietly", lambda _r, _sh, key: trace.append(("release", key))
    )
    C.clear()
    try:

        def begin() -> None:
            trace.append(("first-attempt",))

        if permitted:
            assert (
                hmac._sign_hmac_with_key_fallback(rs, vector, on_first_attempt=begin)
                == b"fixture-correct-tag"
            )
            assert trace.count(("first-attempt",)) == 1
            assert ("import", 5) in trace and trace[-1] == ("release", 5)
        else:
            with pytest.raises(pytest.xfail.Exception):
                hmac._sign_hmac_with_key_fallback(rs, vector, on_first_attempt=begin)
            expected: list[tuple[str] | tuple[str, int]] = [("import", 4)]
            if phase != "C_CreateObject":
                expected.extend([("first-attempt",), ("sign", 4), ("release", 4)])
            assert trace == expected
            (rec,) = C.get_records()
            assert rec.reason == "not_operational" and rec.operation == phase
            assert rec.actual_ckr == hmac.ckr_name(ckr)
            assert rec.vector_id == "tcId=17" and rec.source == "positive-fixture"
    finally:
        C.clear()


@pytest.mark.parametrize("phase", ["setup", "sign"])
def test_hmac_never_invents_a_terminal_operation(
    monkeypatch: pytest.MonkeyPatch, hmac: ModuleType, phase: str
) -> None:
    refusal = CkrAssertionError("fixture without an operation receipt", int(CKR_KEY_SIZE_RANGE))
    imports: list[int] = []
    closed: list[int] = []

    def prepare(_session: Any, kind: int, *_args: Any, **_kwargs: Any) -> int:
        imports.append(kind)
        if phase == "setup":
            raise refusal
        return 7

    def sign(*_args: Any) -> bytes:
        raise refusal

    monkeypatch.setattr(hmac, "import_secret_key_negotiated", prepare)
    monkeypatch.setattr(hmac, "sign_single", sign)
    monkeypatch.setattr(hmac, "destroy_quietly", lambda _raw, _sh, key: closed.append(key))
    with pytest.raises(CkrAssertionError) as outcome:
        hmac._sign_hmac_with_key_fallback(_HmacSession(), _hmac_vec())
    assert outcome.value is refusal
    assert imports == [int(CKK_SHA256_HMAC)]
    assert closed == ([] if phase == "setup" else [7])
    assert not C.get_records()
