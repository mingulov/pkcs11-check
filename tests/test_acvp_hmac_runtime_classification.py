"""Regression tests for ACVP HMAC runtime-result classification."""

from __future__ import annotations

import importlib.util
from pathlib import Path
from types import ModuleType, SimpleNamespace
from typing import Any

import pytest

from pkcs11_check import classification as C  # noqa: N812
from pkcs11_check._vector_effect import VectorCase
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
    """Generic runtime rejection after advertised HMAC support is an xfail finding.

    Pins the full classification record, not just the raised outcome type: a
    reason/kind/label swap that kept the same ``pytest.xfail.Exception`` type would
    otherwise pass silently.
    """

    def _sign_general_error(*_args: Any, **_kwargs: Any) -> bytes:
        raise CkrAssertionError("Unexpected CK_RV CKR_GENERAL_ERROR", int(CKR_GENERAL_ERROR))

    monkeypatch.setattr(hmac, "import_secret_key_negotiated", lambda *_args, **_kwargs: 1)
    monkeypatch.setattr(hmac, "sign_single", _sign_general_error)
    monkeypatch.setattr(hmac, "destroy_quietly", lambda *_args: None)

    with pytest.raises(pytest.xfail.Exception, match="advertised but imported HMAC key"):
        hmac._sign_hmac_with_key_fallback(_HmacSession(), _hmac_vec())

    records = C.get_records()
    assert len(records) == 1
    record = records[0]
    assert record.reason == "not_operational"
    assert record.outcome == "xfail"
    assert record.severity == "LOW"
    assert record.kind == "crypto"
    assert record.label == "SHA256_HMAC:sign"
    assert record.summary.startswith(
        "SHA256_HMAC advertised but imported HMAC key was not accepted:"
    )
    # Both the typed HMAC key type and the GENERIC_SECRET fallback were tried and
    # both hit the same clean rejection -- the fallback loop itself is exercised,
    # not just its final outcome.
    assert f"key_type=0x{int(CKK_SHA256_HMAC):x}: Unexpected CK_RV CKR_GENERAL_ERROR" in (
        record.summary
    )
    assert f"key_type=0x{int(CKK_GENERIC_SECRET):x}: Unexpected CK_RV CKR_GENERAL_ERROR" in (
        record.summary
    )
    assert record.operation is None
    assert record.mechanism is None
    assert record.expected_ckr is None
    assert record.actual_ckr is None
    assert record.spec_ref == ""
    assert record.source is None
    assert record.vector_id is None
    assert record.params is None
    assert record.detail is None


@pytest.mark.parametrize(
    ("typed", "fallback", "rv"),
    [
        ("setup", "setup", CKR_GENERAL_ERROR),
        ("sign", "sign", CKR_KEY_SIZE_RANGE),
        ("setup", "sign", CKR_KEY_SIZE_RANGE),
        ("sign", "setup", CKR_GENERAL_ERROR),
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
            raise CkrAssertionError(f"{where} rejection", int(rv))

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
    with pytest.raises(pytest.xfail.Exception):
        hmac.test_acvp_hmac(session, "generated-tc42", vec, case)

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
    assert record.operation == ("C_Sign" if attempted else "C_CreateObject")
    assert record.label == ("SHA256_HMAC:sign" if attempted else "SHA256_HMAC:import")
    assert ("advertised but imported HMAC key" in record.summary) is attempted
    assert ("also failed during key setup" in record.summary) is (typed != fallback)
    for kind, phase in phases.items():
        assert f"key_type=0x{kind:x}: {phase} rejection" in record.summary


@pytest.mark.parametrize("rejected", ["setup", "sign", None])
def test_successful_hmac_fallback_observes_first_operation_once(
    monkeypatch: pytest.MonkeyPatch, hmac: ModuleType, rejected: str | None
) -> None:
    typed, generic = int(CKK_SHA256_HMAC), int(CKK_GENERIC_SECRET)
    trace: list[tuple[str, int]] = []

    def step(phase: str, kind: int) -> None:
        trace.append((phase, kind))
        if kind == typed and phase == rejected:
            raise CkrAssertionError("synthetic rejection", int(CKR_KEY_SIZE_RANGE))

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
