"""Valid data that a module refuses for their length are an expected failure, whatever the test.

CKR_DATA_LEN_RANGE says that the module has a limit, for example that it takes no empty message.
It does not say that the data are wrong.
"""

from __future__ import annotations

import importlib.util
from collections.abc import Callable
from pathlib import Path
from types import ModuleType, SimpleNamespace
from typing import Any

import pytest

from pkcs11_check import classification as shared
from pkcs11_check.raw.draft33 import CKM_SHAKE_128
from pkcs11_check.raw.rv import CkrAssertionError, ckr_name
from pkcs11_check.raw.types_std import (
    CKK_SHA256_HMAC,
    CKM_SHA256,
    CKM_SHA256_HMAC,
    CKR_DATA_INVALID,
    CKR_DATA_LEN_RANGE,
    CKR_DEVICE_ERROR,
    CKR_DEVICE_MEMORY,
    CKR_HOST_MEMORY,
    CKR_OK,
    CKR_SESSION_HANDLE_INVALID,
)
from pkcs11_check.testcases import test_digest
from pkcs11_check.testcases.acvp import acvp_loader
from pkcs11_check.testcases.acvp.aes import base_runner_aead
from pkcs11_check.testcases.wycheproof import test_wycheproof_hmac

_RS: Any = SimpleNamespace(
    raw=SimpleNamespace(
        C_DigestXofInit=lambda *_a: int(CKR_OK),
        C_DigestXofFinal=lambda *_a: int(CKR_DATA_LEN_RANGE),
        C_DigestXofUpdate=lambda *_a: int(CKR_DATA_LEN_RANGE),
    ),
    sh=1,
    slot_id=0,
    has_mechanism=lambda _name: True,
)


def _acvp(monkeypatch: pytest.MonkeyPatch, name: str) -> ModuleType:
    """The test file ``name``, also on a machine without the vectors."""
    monkeypatch.setattr(acvp_loader, "ACVP_AVAILABLE", True)
    monkeypatch.setattr(acvp_loader, "load_acvp_vectors", lambda _name: [])
    path = Path(acvp_loader.__file__).with_name(f"{name}.py")
    spec = importlib.util.spec_from_file_location(f"copy_of_{name}", path)
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _refuse(function: str, code: int = CKR_DATA_LEN_RANGE) -> Callable[..., Any]:
    def call(*_args: Any, **_kwargs: Any) -> Any:
        raise CkrAssertionError(ckr_name(code), int(code), function)

    return call


def _digest(monkeypatch: pytest.MonkeyPatch, code: int = CKR_DATA_LEN_RANGE) -> None:
    monkeypatch.setattr(test_digest, "digest_single", _refuse("C_Digest", code))
    test_digest._digest_or_xfail(_RS, CKM_SHA256, b"")


def _acvp_hash(monkeypatch: pytest.MonkeyPatch, code: int = CKR_DATA_LEN_RANGE) -> None:
    hashes = _acvp(monkeypatch, "test_acvp_hash")
    monkeypatch.setattr(hashes, "digest_single", _refuse("C_Digest", code))
    vector = {"mech_name": "SHA256", "mech": CKM_SHA256, "msg": b"", "expected_md": bytes(32)}
    hashes.test_acvp_hash(_RS, "tc1", vector)


def _acvp_sha3(monkeypatch: pytest.MonkeyPatch, code: int = CKR_DATA_LEN_RANGE) -> None:
    hashes = _acvp(monkeypatch, "test_acvp_sha3")
    monkeypatch.setattr(hashes, "digest_single", _refuse("C_Digest", code))
    vector = {"alg_name": "SHA3-256-2.0", "msg": b"", "expected_md": bytes(32)}
    hashes.test_acvp_sha3(_RS, "tc1", vector)


def _acvp_shake(monkeypatch: pytest.MonkeyPatch) -> None:
    hashes = _acvp(monkeypatch, "test_acvp_hash")
    monkeypatch.setattr(hashes, "draft_mechanism_or_skip", lambda _rs, mechanism: mechanism)
    vector = {"mechanism": CKM_SHAKE_128, "msg": b"", "out_len_bytes": 16}
    hashes.test_acvp_shake(_RS, "tc1", vector)


def _acvp_hmac(monkeypatch: pytest.MonkeyPatch) -> None:
    hmac = _acvp(monkeypatch, "test_acvp_hmac")
    monkeypatch.setattr(hmac, "import_secret_key_negotiated", lambda *_a, **_k: 1)
    monkeypatch.setattr(hmac, "sign_single", _refuse("C_Sign"))
    monkeypatch.setattr(hmac, "destroy_quietly", lambda *_a: None)
    vector = {"key_type": int(CKK_SHA256_HMAC), "mechanism": int(CKM_SHA256_HMAC)}
    vector |= {"mech_display": "SHA256_HMAC", "key": b"k", "msg": b""}
    hmac._sign_hmac_with_key_fallback(_RS, vector)


def _wycheproof_hmac(monkeypatch: pytest.MonkeyPatch) -> None:
    try:
        _refuse("C_Verify")()
    except CkrAssertionError as refused:
        test_wycheproof_hmac._xfail_if_hmac_runtime_reject(refused, "tc1")


@pytest.mark.parametrize(
    "run", [_digest, _acvp_hash, _acvp_sha3, _acvp_shake, _acvp_hmac, _wycheproof_hmac]
)
def test_a_limit_on_the_length_is_an_expected_failure(
    monkeypatch: pytest.MonkeyPatch, run: Callable[[pytest.MonkeyPatch], None]
) -> None:
    shared.clear()
    try:
        with pytest.raises(pytest.xfail.Exception, match=r"CKR_DATA_LEN_RANGE|0x00000021"):
            run(monkeypatch)
        (record,) = shared.get_records()
        assert record.reason == "not_operational"
    finally:
        shared.clear()


_DIGESTS = [_digest, _acvp_hash, _acvp_sha3]


@pytest.mark.parametrize("run", _DIGESTS)
@pytest.mark.parametrize("code", [CKR_DEVICE_ERROR, CKR_DEVICE_MEMORY, CKR_HOST_MEMORY])
def test_a_digest_that_does_not_work_is_an_expected_failure(
    monkeypatch: pytest.MonkeyPatch, run: Callable[..., None], code: int
) -> None:
    try:
        with pytest.raises(pytest.xfail.Exception, match=ckr_name(code)):
            run(monkeypatch, code)
    finally:
        shared.clear()


@pytest.mark.parametrize("run", _DIGESTS)
@pytest.mark.parametrize("code", [CKR_DATA_INVALID, CKR_SESSION_HANDLE_INVALID])
def test_a_digest_test_does_not_excuse_every_code(
    monkeypatch: pytest.MonkeyPatch, run: Callable[..., None], code: int
) -> None:
    """No message is invalid for a digest, and a session has to live on."""
    with pytest.raises(CkrAssertionError, match=ckr_name(code)):
        run(monkeypatch, code)
    assert not shared.get_records()


@pytest.mark.parametrize("mode", ["gcm", "ccm"])
def test_a_mistake_of_ours_in_the_parameters_is_not_blamed_on_the_module(
    monkeypatch: pytest.MonkeyPatch, mode: str
) -> None:
    def broken(*_args: Any, **_kwargs: Any) -> Any:
        raise TypeError("a mistake of ours")

    monkeypatch.setattr(base_runner_aead, f"mech_{mode}", broken)
    vector = {"key": bytes(16), "iv": bytes(12), "nonce": bytes(12), "pt": b"", "aad": b""}
    vector |= {"tag_len_bits": 128, "tag_len": 16}
    with pytest.raises(TypeError, match="a mistake of ours"):
        getattr(base_runner_aead, f"run_{mode}_encrypt_test")(_RS, "tc1", vector)
    assert not shared.get_records()
