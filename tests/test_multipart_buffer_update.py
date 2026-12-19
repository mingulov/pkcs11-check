"""Active multipart buffer probes require an accepted Update before Final."""

from __future__ import annotations

import hashlib
from types import SimpleNamespace
from typing import Any

import pytest

from pkcs11_check.classification import get_records
from pkcs11_check.raw.rv import is_standard_ckr, is_vendor_defined_ckr
from pkcs11_check.raw.types_std import (
    CKR_ARGUMENTS_BAD,
    CKR_BUFFER_TOO_SMALL,
    CKR_CRYPTOKI_NOT_INITIALIZED,
    CKR_DEVICE_ERROR,
    CKR_DEVICE_REMOVED,
    CKR_FUNCTION_FAILED,
    CKR_FUNCTION_NOT_SUPPORTED,
    CKR_GENERAL_ERROR,
    CKR_MECHANISM_INVALID,
    CKR_OK,
    CKR_SESSION_CLOSED,
    CKR_SESSION_HANDLE_INVALID,
    CKR_TOKEN_NOT_PRESENT,
)
from pkcs11_check.testcases import test_buffers


class _BufferModule:
    def __init__(self, status: int, width: int, init_status: int = int(CKR_OK)) -> None:
        self.status = status
        self.init_status = init_status
        self.updates = 0
        self.width = width
        self.requests: list[int | None] = []
        self.message = b""

    def digest_init(self, _session: int, _mechanism: Any) -> int:
        return self.init_status

    def sign_init(self, _session: int, _mechanism: Any, _key: int) -> int:
        return self.init_status

    C_DigestInit = digest_init
    C_SignInit = sign_init

    def update(self, _session: int, data: Any, length: int) -> int:
        self.updates += 1
        self.message = bytes(data[:length])
        return self.status

    C_DigestUpdate = update
    C_SignUpdate = update

    def finish(self, _session: int, out: Any, length: Any) -> int:
        capacity = int(length._obj.value) if out is not None else None
        self.requests.append(capacity)
        length._obj.value = self.width
        if capacity is not None and capacity < self.width:
            return int(CKR_BUFFER_TOO_SMALL)
        if self.width == 32 and out is not None:
            out[:32] = hashlib.sha256(self.message).digest()
        return int(CKR_OK)

    C_DigestFinal = finish
    C_SignFinal = finish


_ROUTES = [
    pytest.param(
        "test_digest_final_buffer_too_small_then_correct",
        "C_DigestUpdate",
        "CKM_SHA256",
        (8, 32),
        id="digest-too-small",
    ),
    pytest.param(
        "test_digest_final_preserves_state_across_multiple_retries",
        "C_DigestUpdate",
        "CKM_SHA256",
        (1, 8, 16, 32),
        id="digest-retries",
    ),
    pytest.param(
        "test_digest_final_probe_null_buffer_returns_size",
        "C_DigestUpdate",
        "CKM_SHA256",
        (None, 32),
        id="digest-null-probe",
    ),
    pytest.param(
        "test_digest_final_with_oversize_buffer_writes_actual_size",
        "C_DigestUpdate",
        "CKM_SHA256",
        (1024,),
        id="digest-oversize",
    ),
    pytest.param(
        "test_sign_final_buffer_too_small_then_correct",
        "C_SignUpdate",
        "CKM_SHA256_RSA_PKCS",
        (16, 256),
        id="sign-retry",
    ),
]


# A clean refusal of an Update on valid input, for an advertised mechanism, is
# "advertised but not operational" (xfail), whatever the defined code; only an
# undefined value is a failure.
_CLEAN_REFUSALS = [
    CKR_FUNCTION_FAILED,
    CKR_FUNCTION_NOT_SUPPORTED,
    CKR_MECHANISM_INVALID,
    CKR_ARGUMENTS_BAD,
]
_INIT_OP = {"C_DigestUpdate": "C_DigestInit", "C_SignUpdate": "C_SignInit"}
_FORMER_LOSS_CODES = [
    CKR_GENERAL_ERROR,
    CKR_DEVICE_ERROR,
    CKR_DEVICE_REMOVED,
    CKR_SESSION_CLOSED,
    CKR_SESSION_HANDLE_INVALID,
    CKR_TOKEN_NOT_PRESENT,
    CKR_CRYPTOKI_NOT_INITIALIZED,
]


def _run(
    monkeypatch: pytest.MonkeyPatch,
    node: str,
    operation: str,
    status: int,
    init_status: int = int(CKR_OK),
) -> tuple[_BufferModule, list[int], Any]:
    signing = operation == "C_SignUpdate"
    module = _BufferModule(status, 256 if signing else 32, init_status)
    session = SimpleNamespace(raw=module, sh=1, has_mechanism=lambda _name: True)
    monkeypatch.setattr(test_buffers, "_gen_rsa_sign_buffer_keypair", lambda _rs: (31, 32))
    destroyed: list[int] = []
    monkeypatch.setattr(test_buffers, "destroy_quietly", lambda _m, _s, h: destroyed.append(h))
    return (
        module,
        destroyed,
        lambda: getattr(test_buffers.TestOutputBufferEdgeCases(), node)(session),
    )


@pytest.mark.parametrize(("node", "operation", "mechanism", "requests"), _ROUTES)
def test_accepted_update_reaches_every_probe(
    monkeypatch: pytest.MonkeyPatch,
    node: str,
    operation: str,
    mechanism: str,
    requests: tuple[int | None, ...],
) -> None:
    module, destroyed, route = _run(monkeypatch, node, operation, int(CKR_OK))
    route()
    assert tuple(module.requests) == requests
    assert get_records() == []
    assert destroyed == ([31, 32] if operation == "C_SignUpdate" else [])


@pytest.mark.parametrize(("node", "operation", "mechanism", "requests"), _ROUTES)
@pytest.mark.parametrize("status", _CLEAN_REFUSALS, ids=lambda c: str(c))
def test_clean_update_refusal_is_not_operational(
    monkeypatch: pytest.MonkeyPatch,
    node: str,
    operation: str,
    mechanism: str,
    requests: tuple[int | None, ...],
    status: Any,
) -> None:
    module, destroyed, route = _run(monkeypatch, node, operation, int(status))
    with pytest.raises(pytest.xfail.Exception):
        route()
    assert module.requests == []
    (record,) = get_records()
    assert (record.outcome, record.reason) == ("xfail", "not_operational")
    assert record.operation == operation and record.mechanism == mechanism
    assert record.actual_ckr == str(status)
    assert record.expected_ckr == ["CKR_OK"]
    assert "output probe not run" in record.summary
    assert destroyed == ([31, 32] if operation == "C_SignUpdate" else [])


@pytest.mark.parametrize(("node", "operation", "mechanism", "requests"), _ROUTES)
@pytest.mark.parametrize("status", _FORMER_LOSS_CODES, ids=lambda c: str(c))
def test_every_defined_update_refusal_is_not_operational(
    monkeypatch: pytest.MonkeyPatch,
    node: str,
    operation: str,
    mechanism: str,
    requests: tuple[int | None, ...],
    status: Any,
) -> None:
    """No lifecycle claim without a measured effect: loss-class codes are xfail too."""
    module, _destroyed, route = _run(monkeypatch, node, operation, int(status))
    with pytest.raises(pytest.xfail.Exception):
        route()
    assert module.requests == []
    (record,) = get_records()
    assert (record.outcome, record.reason, record.kind) == ("xfail", "not_operational", None)
    assert record.operation == operation and record.mechanism == mechanism
    assert record.actual_ckr == str(status)


@pytest.mark.parametrize(("node", "operation", "mechanism", "requests"), _ROUTES)
@pytest.mark.parametrize("stage", ["update", "init"])
def test_undefined_refusal_is_a_metadata_failure(
    monkeypatch: pytest.MonkeyPatch,
    node: str,
    operation: str,
    mechanism: str,
    requests: tuple[int | None, ...],
    stage: str,
) -> None:
    rv = 0x1000
    assert not (is_standard_ckr(rv) or is_vendor_defined_ckr(rv))
    ok = int(CKR_OK)
    module, _destroyed, route = _run(
        monkeypatch, node, operation, rv if stage == "update" else ok, rv if stage == "init" else ok
    )
    with pytest.raises(pytest.fail.Exception):
        route()
    assert module.requests == []
    (record,) = get_records()
    assert (record.outcome, record.reason, record.kind) == (
        "fail",
        "self_contradiction",
        "metadata",
    )
    assert record.mechanism == mechanism
    assert record.operation == (operation if stage == "update" else _INIT_OP[operation])
    assert record.actual_ckr == "0x00001000"
    assert record.detail == {"ckr_validity": "undefined"}


@pytest.mark.parametrize(("node", "operation", "mechanism", "requests"), _ROUTES)
@pytest.mark.parametrize("status", [CKR_FUNCTION_FAILED, CKR_DEVICE_ERROR], ids=lambda c: str(c))
def test_advertised_init_refusal_is_not_operational(
    monkeypatch: pytest.MonkeyPatch,
    node: str,
    operation: str,
    mechanism: str,
    requests: tuple[int | None, ...],
    status: Any,
) -> None:
    module, _destroyed, route = _run(monkeypatch, node, operation, int(CKR_OK), int(status))
    with pytest.raises(pytest.xfail.Exception):
        route()
    assert module.updates == 0 and module.requests == []
    (record,) = get_records()
    assert (record.outcome, record.reason) == ("xfail", "not_operational")
    assert record.operation == _INIT_OP[operation] and record.mechanism == mechanism
    assert record.actual_ckr == str(status)
    assert record.expected_ckr == ["CKR_OK"]
