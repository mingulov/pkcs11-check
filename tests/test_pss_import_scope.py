"""One public-key import result describes that request, not a key-size class."""

from __future__ import annotations

from collections.abc import Iterator
from types import SimpleNamespace
from typing import Any

import pytest

from pkcs11_check import classification as C  # noqa: N812
from pkcs11_check.raw import types_std as ck
from pkcs11_check.raw.rv import CkrAssertionError, ckr_name
from pkcs11_check.testcases.wycheproof import test_wycheproof_rsa_pss as pss

_CHECKS = {"combined": pss.test_rsa_pss, "raw": pss.test_rsa_pss_raw}


@pytest.fixture(autouse=True)
def _isolate(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    """Stop at the routing boundary; all values below are inert metadata."""
    C.clear()
    monkeypatch.setattr(pss, "mech_pss", lambda *_a, **_k: object())
    monkeypatch.setattr(pss, "raw_pss_digest", lambda *_a: b"synthetic route")
    try:
        yield
    finally:
        C.clear()


def _row(number: int) -> dict[str, Any]:
    return {
        "msg": b"test".hex(),
        "sig": b"fixture".hex(),
        "result": "valid",
        "_sha": "SHA-256",
        "_hash_mech": int(ck.CKM_SHA256),
        "_mgf": int(ck.CKG_MGF1_SHA256),
        "_sLen": 32,
        "_mechanism": int(ck.CKM_SHA256_RSA_PKCS_PSS),
        "_group": {
            "publicKey": {"modulus": bytes([number] * 256).hex(), "publicExponent": "010001"}
        },
    }


@pytest.mark.parametrize("first", _CHECKS)
@pytest.mark.parametrize("later", _CHECKS)
@pytest.mark.parametrize("rv", [ck.CKR_KEY_SIZE_RANGE, ck.CKR_TEMPLATE_INCONSISTENT])
@pytest.mark.parametrize("fresh_session", [False, True])
def test_refused_import_cannot_cancel_a_later_same_width_row(
    monkeypatch: pytest.MonkeyPatch, first: str, later: str, rv: int, fresh_session: bool
) -> None:
    imports: list[tuple[int, bytes]] = []
    dispatched: list[str] = []

    def provision(session: Any, *, n: bytes, e: bytes, attrs: dict[int, bool]) -> int:
        assert attrs == {ck.CKA_VERIFY: True} and e == b"\x01\x00\x01"
        imports.append((session.sh, n))
        if len(imports) == 1:
            raise CkrAssertionError("fixture import not applicable", rv)
        return 71

    def dispatch(_session: Any, key: int, _row: Any, label: str, **kw: Any) -> None:
        assert key == 71
        dispatched.append(label)

    monkeypatch.setattr(pss, "import_rsa_public_key_negotiated", provision)
    monkeypatch.setattr(pss, "_run_pss_verify_leg", dispatch)
    session = SimpleNamespace(sh=7, has_mechanism=lambda _: True)
    C.set_mechanism("CKM_STALE", operation="C_GenerateKey")
    with pytest.raises(pytest.xfail.Exception):
        _CHECKS[first](session, "first", _row(17))
    (record,) = C.get_records()
    C.clear()
    if fresh_session:
        session = SimpleNamespace(sh=8, has_mechanism=lambda _: True)
    try:
        _CHECKS[later](session, "later", _row(19))
    except pytest.xfail.Exception:
        pytest.fail("a different row inherited an earlier import refusal")
    assert imports == [(7, bytes([17] * 256)), (session.sh, bytes([19] * 256))]
    assert dispatched == ["later[raw]" if later == "raw" else "later"]
    assert not C.get_records()
    assert record.reason == "not_operational"
    assert record.operation == "C_CreateObject" and record.mechanism is None
    assert record.actual_ckr == ckr_name(int(rv))
    assert record.detail == {
        "consumer_operation": "C_Verify",
        "consumer_mechanism": "CKM_RSA_PKCS_PSS" if first == "raw" else "CKM_SHA256_RSA_PKCS_PSS",
    }


@pytest.mark.parametrize("route", _CHECKS)
@pytest.mark.parametrize(
    "error",
    [
        CkrAssertionError("device unavailable", int(ck.CKR_DEVICE_ERROR)),
        AssertionError("fixture error"),
    ],
)
def test_unexpected_import_error_is_not_an_unsupported_parameter(
    monkeypatch: pytest.MonkeyPatch, route: str, error: AssertionError
) -> None:
    def provision(*_a: Any, **_kw: Any) -> int:
        raise error

    monkeypatch.setattr(pss, "import_rsa_public_key_negotiated", provision)
    session = SimpleNamespace(sh=7, has_mechanism=lambda _: True)
    try:
        with pytest.raises(type(error)) as info:
            _CHECKS[route](session, "error", _row(23))
    except pytest.xfail.Exception:
        pytest.fail("an unexpected setup error became a capability result")
    assert info.value is error and not C.get_records()
