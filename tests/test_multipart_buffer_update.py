"""Active multipart buffer probes require an accepted Update before Final."""

from __future__ import annotations

import hashlib
from types import SimpleNamespace
from typing import Any

import pytest

from pkcs11_check.classification import get_records
from pkcs11_check.raw.types_std import CKR_BUFFER_TOO_SMALL, CKR_DEVICE_ERROR, CKR_OK
from pkcs11_check.testcases import test_buffers


class _BufferModule:
    def __init__(self, status: int, width: int) -> None:
        self.status = status
        self.width = width
        self.requests: list[int | None] = []
        self.message = b""

    def digest_init(self, _session: int, _mechanism: Any) -> int:
        return int(CKR_OK)

    def sign_init(self, _session: int, _mechanism: Any, _key: int) -> int:
        return int(CKR_OK)

    C_DigestInit = digest_init
    C_SignInit = sign_init

    def update(self, _session: int, data: Any, length: int) -> int:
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


@pytest.mark.parametrize(("node", "operation", "mechanism", "requests"), _ROUTES)
@pytest.mark.parametrize("failed", [False, True], ids=["accepted-update", "update-refused"])
def test_multipart_buffer_requires_accepted_update(
    monkeypatch: pytest.MonkeyPatch,
    node: str,
    operation: str,
    mechanism: str,
    requests: tuple[int | None, ...],
    failed: bool,
) -> None:
    signing = operation == "C_SignUpdate"
    module = _BufferModule(int(CKR_DEVICE_ERROR if failed else CKR_OK), 256 if signing else 32)
    session = SimpleNamespace(raw=module, sh=1, has_mechanism=lambda _name: True)
    monkeypatch.setattr(test_buffers, "_gen_rsa_sign_buffer_keypair", lambda _rs: (31, 32))
    destroyed: list[int] = []
    monkeypatch.setattr(test_buffers, "destroy_quietly", lambda _m, _s, h: destroyed.append(h))
    route = getattr(test_buffers.TestOutputBufferEdgeCases(), node)

    if failed:
        with pytest.raises(pytest.fail.Exception):
            route(session)
        assert module.requests == []
        (record,) = get_records()
        assert (record.outcome, record.kind, record.reason) == (
            "fail",
            "lifecycle",
            "self_contradiction",
        )
        assert record.operation == operation and record.mechanism == mechanism
        assert record.actual_ckr == "CKR_DEVICE_ERROR"
        assert record.expected_ckr == ["CKR_OK"]
        assert "output probe not run" in record.summary
    else:
        route(session)
        assert tuple(module.requests) == requests
        assert get_records() == []

    assert destroyed == ([31, 32] if signing else [])
