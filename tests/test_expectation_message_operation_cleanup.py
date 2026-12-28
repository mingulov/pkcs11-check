"""Message operation cleanup: a correct and a wrong fake module."""

from __future__ import annotations

from types import SimpleNamespace
from typing import Any

import pytest
from _pytest.outcomes import Failed, XFailed

from pkcs11_check.raw import recipes
from pkcs11_check.raw.types_std import (
    CKF_MESSAGE_DECRYPT,
    CKF_MESSAGE_ENCRYPT,
    CKF_MESSAGE_SIGN,
    CKF_MESSAGE_VERIFY,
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
    with pytest.raises(AssertionError, match="CKR_DEVICE_ERROR"):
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


# --- the final function itself fails, or is not reached ---


class _FinalFails(_MessageModule):
    """Every final function returns an error and ends nothing; C_SessionCancel does."""

    def __init__(self) -> None:
        super().__init__()
        self.cancelled: list[int] = []

    def _init(self, *_a: Any) -> int:
        self.active = True
        return int(CKR_OK)

    def _final(self, *_a: Any) -> int:
        self.finals += 1
        return int(CKR_DEVICE_ERROR)

    C_MessageEncryptInit = C_MessageDecryptInit = C_MessageSignInit = C_MessageVerifyInit = _init
    C_MessageEncryptFinal = C_MessageDecryptFinal = _final  # type: ignore[assignment]
    C_MessageSignFinal = C_MessageVerifyFinal = _final

    def C_SessionCancel(self, _session: int, flags: int) -> int:  # noqa: N802
        self.cancelled.append(int(flags))
        self.active = False
        return int(CKR_OK)


@pytest.mark.parametrize(
    ("operation", "flag"),
    [
        ("Encrypt", CKF_MESSAGE_ENCRYPT),
        ("Decrypt", CKF_MESSAGE_DECRYPT),
        ("Sign", CKF_MESSAGE_SIGN),
        ("Verify", CKF_MESSAGE_VERIFY),
    ],
)
@pytest.mark.parametrize("helper", ["final", "permission", "wrong_key", "bad_param"])
def test_an_operation_that_the_final_function_leaves_open_is_cancelled(
    monkeypatch: pytest.MonkeyPatch, operation: str, flag: int, helper: str
) -> None:
    module = _FinalFails()
    module.active = True
    rs: Any = SimpleNamespace(raw=module, sh=1)
    entry: Any = SimpleNamespace(mech_name="AES_GCM", mech_id=0x1087)
    names = {
        "init_name": f"C_Message{operation}Init",
        "final_name": f"C_Message{operation}Final",
    }
    monkeypatch.setattr(test_mech_message, "_claim_false_or_xfail", lambda *_a: None)
    monkeypatch.setattr(
        test_mech_message, "_message_init_mech_or_skip", lambda _e: recipes.mech_simple(0x1087)
    )
    with pytest.raises((AssertionError, Failed)):
        if helper == "final":
            test_mech_message._message_final_or_fail(rs, entry, final_name=names["final_name"])
        elif helper == "permission":
            test_mech_message._message_permission_init_must_reject(
                rs, entry, key=7, flag=0, label="x", **names
            )
        elif helper == "wrong_key":
            test_mech_message._message_wrong_key_init_must_reject(
                rs, entry, key=7, label="x", **names
            )
        else:
            test_mech_message._message_bad_param_init_must_reject(
                rs, entry=entry, key=7, malformed=True, label="x", **names
            )
    assert not module.active
    assert module.cancelled == [int(flag)]


def test_a_refused_blake2_message_signature_ends_the_operation(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    class Module(_MessageModule):
        C_MessageSignInit = _MessageModule.C_MessageEncryptInit
        C_MessageSignFinal = _MessageModule.C_MessageEncryptFinal

        def C_SignMessage(self, *_a: Any) -> int:  # noqa: N802
            return int(CKR_DEVICE_ERROR)

    module = Module()
    rs: Any = _message_rs(monkeypatch, module)
    rs.has_mechanism_flag = lambda *_a: True
    monkeypatch.setattr(test_mech_message, "destroy_quietly", lambda *_a: None)
    monkeypatch.setattr(
        test_mech_message, "_message_init_mech_or_skip", lambda _e: recipes.mech_simple(1)
    )
    tests = test_mech_message.TestRegistryMessageBlake2GenericSecret()
    with pytest.raises((AssertionError, Failed)):
        tests.test_registry_message_blake2_generic_secret_sign(
            rs, test_mech_message._BLAKE2_MESSAGE_CASES[0]
        )
    assert not module.active


def test_gmac_without_a_final_function_ends_the_operation(monkeypatch: pytest.MonkeyPatch) -> None:
    class Module:
        active = False

        def C_MessageSignInit(self, *_a: Any) -> int:  # noqa: N802
            self.active = True
            return int(CKR_OK)

        def C_SessionCancel(self, *_a: Any) -> int:  # noqa: N802
            self.active = False
            return int(CKR_OK)

    module: Any = Module()
    rs = _message_rs(monkeypatch, module, int(CKF_MESSAGE_SIGN))
    test_mech_message.TestMessageEncrypt().test_message_sign_aes_gmac(rs)  # type: ignore[arg-type]
    assert not module.active
