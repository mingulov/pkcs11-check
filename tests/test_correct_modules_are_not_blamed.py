"""Answers that PKCS#11 allows, from modules that no other test has: they are no failures."""

from __future__ import annotations

import ctypes
from collections.abc import Iterator
from types import SimpleNamespace
from typing import Any

import pytest
from cryptography.hazmat.primitives.ciphers.aead import AESCCM, AESGCM

from pkcs11_check import classification
from pkcs11_check.compliance import clear_notes
from pkcs11_check.raw import types_std as ck
from pkcs11_check.raw.rv import CkrAssertionError
from pkcs11_check.testcases import test_mech_negative as negative
from pkcs11_check.testcases import test_object_size as object_size
from pkcs11_check.testcases import test_tls_known_answers as tls
from pkcs11_check.testcases._usable_sizes import AES, sized
from pkcs11_check.testcases.mechanism_catalog import MechEntry
from pkcs11_check.testcases.mechanism_registry import MechConfig, ParamRecipe
from pkcs11_check.testcases.security import test_parameter_validation as validation
from tests.test_unnamed_refusals import outcome

SESSION = SimpleNamespace(
    raw=object(), sh=1, has_mechanism=lambda _name: True, has_mechanism_flag=lambda _m, _f: True
)


@pytest.fixture(autouse=True)
def _clean() -> Iterator[None]:
    classification.clear()
    clear_notes()
    yield
    classification.clear()
    clear_notes()


def refuse(function: str, code: int) -> Any:
    def answer(*_args: Any, **_kwargs: Any) -> Any:
        raise CkrAssertionError("refused", int(code), function)

    return answer


def test_the_size_of_a_sensitive_object_may_be_a_secret(monkeypatch: pytest.MonkeyPatch) -> None:
    """The example of PKCS#11 for C_GetObjectSize expects just this code."""

    def judged(code: int) -> str:
        monkeypatch.setattr(object_size, "get_object_size", refuse("C_GetObjectSize", code))
        return outcome(lambda: object_size._safe_get_size(None, 1, 5))

    assert judged(ck.CKR_INFORMATION_SENSITIVE) == "skip"
    assert judged(ck.CKR_OBJECT_HANDLE_INVALID) == "fail"


def test_a_function_of_old_versions_of_tls_may_be_missing(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(tls, "import_base_key", lambda *_a, **_k: 1)
    monkeypatch.setattr(tls, "skip_unless_mechanism", lambda *_a: None)
    monkeypatch.setattr(tls, "destroy_quietly", lambda *_a: None)
    monkeypatch.setattr(tls, "sign_single", refuse("C_SignInit", ck.CKR_ARGUMENTS_BAD))
    assert outcome(lambda: tls.test_finished_mac(SESSION, "TLS_MAC", "TLS-1.0", 1)) == "skip"
    assert outcome(lambda: tls.test_finished_mac(SESSION, "TLS_MAC", "SHA-256", 1)) == "xfail"
    monkeypatch.setattr(tls, "sign_single", lambda *_a, **_k: bytes(12))
    assert outcome(lambda: tls.test_finished_mac(SESSION, "TLS_MAC", "TLS-1.0", 1)) == "fail"


def test_a_key_does_not_have_to_wrap_itself(monkeypatch: pytest.MonkeyPatch) -> None:
    """Some modules refuse that, with CKR_KEY_NOT_WRAPPABLE."""
    wrapped: list[tuple[int, int]] = []

    def wrap(_raw: Any, _session: int, wrapping: int, target: int, *_more: Any) -> bytes:
        wrapped.append((wrapping, target))
        return b"blob"

    made, destroyed = iter([31, 32]), []
    monkeypatch.setattr(negative, "wrap_key", wrap)
    monkeypatch.setattr(negative, "gen_aes_key_or_xfail", lambda *_a, **_k: next(made))
    monkeypatch.setattr(negative, "unwrap_key", lambda *_a, **_k: 77)
    monkeypatch.setattr(
        negative, "destroy_quietly", lambda _r, _s, handle: destroyed.append(handle)
    )
    mech = negative.mech_simple(ck.CKM_AES_KEY_WRAP)
    assert negative._send_unwrap(SESSION, mech, 8, 9) == ck.CKR_OK
    ((wrapping, target),) = wrapped
    assert wrapping == 9 and target == 31 and sorted(destroyed) == [31, 77]


class Aead:
    """AES-GCM and AES-CCM that take each IV once for an encryption, as some modules do."""

    def __init__(self, *, strict: bool, wrong: bool = False) -> None:
        self.strict, self.wrong = strict, wrong
        self.seen: set[bytes] = set()

    def _init(self, mech: Any, encrypts: bool) -> int:
        kind = ctypes.cast(mech, ctypes.POINTER(ck.CK_MECHANISM)).contents
        gcm = kind.mechanism == ck.CKM_AES_GCM
        shape = ck.CK_GCM_PARAMS if gcm else ck.CK_CCM_PARAMS
        given = ctypes.cast(kind.pParameter, ctypes.POINTER(shape)).contents
        size = given.ulIvLen if gcm else given.ulNonceLen
        iv = ctypes.string_at(given.pIv if gcm else given.pNonce, size)
        mac = given.ulTagBits // 8 if gcm else given.ulMACLen
        right = mac in range(17) if gcm else 7 <= size <= 13 and mac in range(4, 17, 2)
        if not right or (encrypts and self.strict and iv in self.seen):
            return int(ck.CKR_MECHANISM_PARAM_INVALID)
        if encrypts:
            self.seen.add(iv)
        self.iv, self.gcm = iv, gcm
        return int(ck.CKR_OK)

    def _call(self, data: Any, size: int, out: Any, out_size: Any, encrypts: bool) -> int:
        cipher: Any = AESGCM(bytes(16)) if self.gcm else AESCCM(bytes(16))
        run = cipher.encrypt if encrypts else cipher.decrypt
        result = run(self.iv, bytes(data[:size]), None)
        if self.wrong and encrypts and len(self.seen) > 1:
            result = bytes([result[0] ^ 1]) + result[1:]
        ctypes.memmove(out, result, len(result))
        ctypes.cast(out_size, ctypes.POINTER(ck.CK_ULONG)).contents.value = len(result)
        return int(ck.CKR_OK)

    def C_EncryptInit(self, _s: int, mech: Any, _k: int) -> int:  # noqa: N802
        return self._init(mech, True)

    def C_DecryptInit(self, _s: int, mech: Any, _k: int) -> int:  # noqa: N802
        return self._init(mech, False)

    def C_Encrypt(self, _s: int, data: Any, size: int, out: Any, out_size: Any) -> int:  # noqa: N802
        return self._call(data, size, out, out_size, True)

    def C_Decrypt(self, _s: int, data: Any, size: int, out: Any, out_size: Any) -> int:  # noqa: N802
        try:
            return self._call(data, size, out, out_size, False)
        except Exception:  # noqa: BLE001
            return int(ck.CKR_ENCRYPTED_DATA_INVALID)


@pytest.mark.parametrize("strict", [False, True])
@pytest.mark.parametrize(
    ("name", "lengths"),
    [
        ("AES_GCM", {"tag bits": 136}),
        ("AES_CCM", {"nonce bytes": 14}),
        ("AES_CCM", {"MAC bytes": 5}),
    ],
)
def test_an_iv_may_be_good_for_one_encryption(
    monkeypatch: pytest.MonkeyPatch, name: str, lengths: dict[str, int], strict: bool
) -> None:
    monkeypatch.setattr(validation, "gen_aes_key_or_xfail", lambda *_a, **_k: 5)
    monkeypatch.setattr(validation, "destroy_quietly", lambda *_a: None)

    def judged(raw: Aead) -> str:
        session = SimpleNamespace(**{**vars(SESSION), "raw": raw})
        test = validation.TestAeadLengthsOutOfRange()
        return outcome(lambda: test.test_refused_and_the_next_one_works(session, name, lengths))

    assert judged(Aead(strict=strict)) == "pass"
    assert judged(Aead(strict=strict, wrong=True)) == "fail"


AES_CCM = MechEntry(
    mech_id=int(ck.CKM_AES_CCM),
    mech_name="CKM_AES_CCM",
    flags=int(ck.CKF_WRAP | ck.CKF_UNWRAP),
    min_key_size=16,
    max_key_size=32,
    config=MechConfig(
        key_type=ck.CKK_AES,
        param_required=True,
        param_recipe=ParamRecipe("ccm", {"nonce_len": 7, "data_len": 32, "mac_len": 16}),
    ),
)


@pytest.mark.parametrize(("gives_it", "expected"), [(False, "pass"), (True, "fail")])
def test_ccm_states_the_length_of_the_key_to_wrap(
    monkeypatch: pytest.MonkeyPatch, gives_it: bool, expected: str
) -> None:
    """Else each module refuses, and nobody learns whether it would give a protected key."""

    def wrap(_raw: Any, _session: int, mech: Any, _wrapping: int, target: int) -> int:
        if mech.params.ulDataLen != 16:
            return int(ck.CKR_MECHANISM_PARAM_INVALID)
        return int(ck.CKR_OK if target == 11 or gives_it else ck.CKR_KEY_UNEXTRACTABLE)

    def make(_rs: Any, _bits: int, *, attrs: dict[Any, Any], **_more: Any) -> int:
        return sized(AES, 128, 11 if attrs[ck.CKA_EXTRACTABLE] else 10)

    monkeypatch.setattr(negative, "wrap_key_rv", wrap)
    monkeypatch.setattr(negative, "gen_aes_key_or_xfail", make)
    monkeypatch.setattr(negative, "gen_symmetric_key", lambda *_a, **_k: 5)
    monkeypatch.setattr(negative, "_claim_false_or_xfail", lambda *_a: None)
    monkeypatch.setattr(negative, "destroy_quietly", lambda *_a: None)
    test = negative.TestMissingPermission()
    assert (
        outcome(lambda: test.test_registry_wrap_of_a_key_that_must_stay(SESSION, AES_CCM))
        == expected
    )


@pytest.mark.parametrize(
    ("code", "expected"),
    [
        (ck.CKR_PUBLIC_KEY_INVALID, "pass"),
        (ck.CKR_FUNCTION_FAILED, "pass"),
        (0x7FFFFFF1, "fail"),
    ],
)
def test_an_undefined_code_is_no_refusal_of_a_low_order_point(
    monkeypatch: pytest.MonkeyPatch, code: int, expected: str
) -> None:
    monkeypatch.setattr(validation, "gen_keypair", lambda *_a, **_k: (1, 2))
    monkeypatch.setattr(validation, "destroy_quietly", lambda *_a: None)
    monkeypatch.setattr(validation, "derive_key", refuse("C_DeriveKey", code))
    test = next(
        getattr(validation, name)()
        for name in dir(validation)
        if hasattr(getattr(validation, name), "test_ecdh_montgomery_low_order_point")
    )
    run = lambda: test.test_ecdh_montgomery_low_order_point(  # noqa: E731
        SESSION, "x25519", bytes(32), 32
    )
    assert outcome(run) == expected


@pytest.mark.parametrize(
    ("code", "expected"),
    [(ck.CKR_KEY_TYPE_INCONSISTENT, "same"), (ck.CKR_OPERATION_NOT_INITIALIZED, "fail")],
)
def test_an_operation_that_began_is_active(code: int, expected: str) -> None:
    """C_SignInit said CKR_OK, so C_Sign must not say that nothing began."""
    raw = SimpleNamespace(C_SignInit=lambda *_a: 0, C_Sign=lambda *_a: int(code))
    session: Any = SimpleNamespace(raw=raw, sh=1)
    seen: list[int] = []
    result = outcome(lambda: seen.append(negative._sign_with(session, 5, ck.CKM_ECDSA)))
    assert (result, seen) == (("pass", [int(code)]) if expected == "same" else ("fail", []))
