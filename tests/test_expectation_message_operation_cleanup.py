"""Message operation cleanup: a correct and a wrong fake module."""

from __future__ import annotations

from types import SimpleNamespace
from typing import Any

import pytest
from _pytest.outcomes import Failed, XFailed

from pkcs11_check.raw import recipes
from pkcs11_check.raw.types_std import (
    CKF_MESSAGE_ENCRYPT,
    CKF_MULTI_MESSAGE,
    CKR_DEVICE_ERROR,
    CKR_FUNCTION_NOT_SUPPORTED,
    CKR_OK,
    CKR_OPERATION_ACTIVE,
)
from pkcs11_check.testcases import (
    test_mech_message,
)
from tests._skip_assert import assert_skips, assert_xfails

# --- message API: a failed test must not leave the shared session busy ---


class _MessageModule:
    """One shared session with at most one message encryption operation."""

    def __init__(self, begin_rv: int = CKR_OK, message_rv: int = CKR_OK) -> None:
        self.active = False
        self.finals = 0
        self.begin_rv = begin_rv
        self.message_rv = message_rv

    def C_MessageEncryptInit(self, *_a: Any) -> int:  # noqa: N802
        if self.active:
            return int(CKR_OPERATION_ACTIVE)
        self.active = True
        return int(CKR_OK)

    def C_MessageEncryptFinal(self, *_a: Any) -> int:  # noqa: N802
        self.finals += 1
        self.active = False
        return int(CKR_OK)

    def C_EncryptMessageBegin(self, *_a: Any) -> int:  # noqa: N802
        return int(self.begin_rv)

    def C_EncryptMessageNext(self, *_a: Any) -> int:  # noqa: N802
        return int(self.message_rv)

    def C_EncryptMessage(self, *_a: Any) -> int:  # noqa: N802
        return int(self.message_rv)

    def available_function_names(self) -> set[str]:
        return set()


def _message_rs(
    monkeypatch: pytest.MonkeyPatch, module: _MessageModule, flags: int = 0
) -> SimpleNamespace:
    monkeypatch.setattr(
        recipes, "get_mechanism_info", lambda *_a: {"flags": int(CKF_MESSAGE_ENCRYPT) | flags}
    )
    monkeypatch.setattr(recipes, "gen_aes_key", lambda *_a, **_k: 7)
    monkeypatch.setattr(recipes, "destroy_quietly", lambda *_a: None)
    monkeypatch.setattr(test_mech_message, "import_secret_key_negotiated", lambda *_a, **_k: 7)
    return SimpleNamespace(raw=module, sh=1, slot_id=1, has_mechanism=lambda _n: True)


def _multipart(rs: Any) -> None:
    test_mech_message.TestMessageEncrypt().test_message_encrypt_multipart_aes_gcm(rs)


def test_multipart_messages_not_offered_skips_and_ends_the_operation(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    module = _MessageModule(begin_rv=CKR_FUNCTION_NOT_SUPPORTED)
    assert_skips(_multipart, _message_rs(monkeypatch, module), match="C_EncryptMessageBegin")
    assert (module.active, module.finals) == (False, 1)


def test_multipart_messages_advertised_but_missing_is_xfail(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    module = _MessageModule(begin_rv=CKR_FUNCTION_NOT_SUPPORTED)
    rs = _message_rs(monkeypatch, module, int(CKF_MULTI_MESSAGE))
    assert_xfails(_multipart, rs, match="C_EncryptMessageBegin")
    assert not module.active


@pytest.mark.parametrize(
    "module",
    [_MessageModule(begin_rv=CKR_DEVICE_ERROR), _MessageModule(message_rv=CKR_DEVICE_ERROR)],
    ids=["begin", "next"],
)
def test_multipart_device_error_fails_and_ends_the_operation(
    monkeypatch: pytest.MonkeyPatch, module: _MessageModule
) -> None:
    with pytest.raises(AssertionError, match="0x00000030"):
        _multipart(_message_rs(monkeypatch, module))
    assert (module.active, module.finals) == (False, 1)


@pytest.mark.parametrize(
    "name",
    [
        "test_message_encrypt_decrypt_aes_gcm",
        "test_message_encrypt_aes_gcm_generated_iv_writeback",
        "test_message_encrypt_aes_ccm_generated_nonce_writeback",
    ],
)
def test_failed_one_part_message_ends_the_operation(
    monkeypatch: pytest.MonkeyPatch, name: str
) -> None:
    module = _MessageModule(message_rv=CKR_DEVICE_ERROR)
    rs = _message_rs(monkeypatch, module)
    method = getattr(test_mech_message.TestMessageEncrypt(), name)
    args: tuple[Any, ...] = (rs,)
    if name == "test_message_encrypt_decrypt_aes_gcm":
        args = (rs, SimpleNamespace(node=SimpleNamespace(user_properties=[])))
    with pytest.raises((AssertionError, Failed)) as caught:
        method(*args)
    assert not isinstance(caught.value, XFailed)
    assert (module.active, module.finals) == (False, 1)
