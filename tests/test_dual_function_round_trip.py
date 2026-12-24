"""The round trips of C_SignEncryptUpdate and C_DecryptVerifyUpdate find wrong results."""

from __future__ import annotations

import hashlib
from collections.abc import Iterator
from types import SimpleNamespace
from typing import Any

import pytest

from pkcs11_check import classification
from pkcs11_check.raw.types_std import (
    CKF_DUAL_CRYPTO_OPERATIONS,
    CKR_FUNCTION_NOT_SUPPORTED,
    CKR_OK,
    CKR_OPERATION_ACTIVE,
    CKR_SIGNATURE_INVALID,
)
from pkcs11_check.testcases import test_dual_function as dual

OK = int(CKR_OK)


def _cipher(data: bytes) -> bytes:
    return bytes(each ^ 0x5A for each in data)


def _mac(data: bytes) -> bytes:
    return hashlib.sha256(data).digest()


class Module:
    """Does the dual operations; ``fault`` names what goes wrong and ``refuses`` what is refused."""

    def __init__(
        self, *, fault: str = "", refuses: dict[str, int] | None = None, flag: bool = True
    ) -> None:
        self.fault, self.refuses, self.flag = fault, refuses or {}, flag
        self.seen = b""

    def __getattr__(self, name: str) -> Any:
        if not name.startswith("C_"):
            raise AttributeError(name)

        def call(*args: Any) -> int:
            return self.refuses.get(name, OK) or getattr(self, f"_{name[2:]}", lambda *_a: OK)(
                *args
            )

        return call

    def _GetTokenInfo(self, _slot: int, info: Any) -> int:  # noqa: N802
        info._obj.flags = int(CKF_DUAL_CRYPTO_OPERATIONS) if self.flag else 0
        return OK

    def _give(self, data: bytes, out: Any, size: Any, faulty: bool) -> int:
        data = bytes([data[0] ^ 1]) + data[1:] if faulty else data
        out[: len(data)] = data
        size._obj.value = len(data)
        return OK

    def _SignEncryptUpdate(self, _s: int, data: Any, n: int, out: Any, size: Any) -> int:  # noqa: N802
        self.seen += b"" if self.fault == "not signed" else bytes(data[:n])
        return self._give(_cipher(bytes(data[:n])), out, size, self.fault == "ciphertext")

    def _DecryptVerifyUpdate(self, _s: int, data: Any, n: int, out: Any, size: Any) -> int:  # noqa: N802
        text = _cipher(bytes(data[:n]))
        self.seen += b"" if self.fault == "not verified" else text
        return self._give(text, out, size, self.fault == "text")

    def _EncryptFinal(self, _s: int, _out: Any, size: Any) -> int:  # noqa: N802
        size._obj.value = 0
        return OK

    _DecryptFinal = _EncryptFinal

    def _SignFinal(self, _s: int, out: Any, size: Any) -> int:  # noqa: N802
        return self._give(_mac(self.seen), out, size, False)

    def _VerifyFinal(self, _s: int, mac: Any, n: int) -> int:  # noqa: N802
        return OK if bytes(mac[:n]) == _mac(self.seen) else int(CKR_SIGNATURE_INVALID)


@pytest.fixture(autouse=True)
def _seams(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    monkeypatch.setattr(dual, "sign_single", lambda _r, _s, _k, _m, data: _mac(data))
    classification.clear()
    yield
    classification.clear()


SIGN = dual.test_sign_encrypt_update_gives_the_results_of_separate_operations
VERIFY = dual.test_decrypt_verify_update_gives_the_text_and_verifies_it


def run(test: Any, module: Module) -> None:
    packed = SimpleNamespace(byref=lambda: None)
    cipher: Any = SimpleNamespace(
        mechanism=0x1081, packed=lambda: packed, encrypt=lambda _rs, _key, data: _cipher(data)
    )
    test(SimpleNamespace(raw=module, sh=1, slot_id=0), (cipher, 1, 2))


@pytest.mark.parametrize("test", [SIGN, VERIFY])
def test_a_correct_module_passes(test: Any) -> None:
    run(test, Module())
    assert classification.get_records() == []


@pytest.mark.parametrize(
    ("test", "fault"),
    [(SIGN, "ciphertext"), (SIGN, "not signed"), (VERIFY, "text"), (VERIFY, "not verified")],
)
def test_a_wrong_result_fails(test: Any, fault: str) -> None:
    with pytest.raises(pytest.fail.Exception):
        run(test, Module(fault=fault))
    (record,) = classification.get_records()
    assert (record.reason, record.kind) == ("wrong_result", "crypto")


@pytest.mark.parametrize(
    ("test", "second", "update"),
    [
        (SIGN, "C_EncryptInit", "C_SignEncryptUpdate"),
        (VERIFY, "C_DecryptInit", "C_DecryptVerifyUpdate"),
    ],
)
def test_one_operation_at_a_time_is_allowed_unless_the_token_says_otherwise(
    test: Any, second: str, update: str
) -> None:
    for refusal in ({second: int(CKR_OPERATION_ACTIVE)}, {update: int(CKR_FUNCTION_NOT_SUPPORTED)}):
        with pytest.raises(pytest.skip.Exception, match="two operations at once"):
            run(test, Module(refuses=refusal, flag=False))
        assert classification.get_records() == []
        with pytest.raises(pytest.xfail.Exception, match="not operational"):
            run(test, Module(refuses=refusal))
        classification.clear()


@pytest.mark.parametrize(("test", "first"), [(SIGN, "C_SignInit"), (VERIFY, "C_VerifyInit")])
def test_a_refused_first_operation_is_not_about_two_of_them(test: Any, first: str) -> None:
    with pytest.raises(pytest.xfail.Exception, match=first):
        run(test, Module(refuses={first: int(CKR_OPERATION_ACTIVE)}, flag=False))


@pytest.mark.parametrize("code", [0x30, 0x05, 0x12345])
@pytest.mark.parametrize(
    ("test", "called"),
    [(SIGN, "C_SignInit"), (SIGN, "C_EncryptInit"), (SIGN, "C_SignEncryptUpdate")]
    + [(VERIFY, "C_DecryptVerifyUpdate"), (VERIFY, "C_DecryptFinal"), (VERIFY, "C_VerifyFinal")],
)
@pytest.mark.parametrize("flag", [True, False])
def test_a_fault_or_an_undefined_code_fails(test: Any, called: str, code: int, flag: bool) -> None:
    with pytest.raises((AssertionError, pytest.fail.Exception)) as caught:
        run(test, Module(refuses={called: code}, flag=flag))
    assert called in str(caught.value)


def test_a_clean_refusal_by_the_vendor_is_expected() -> None:
    with pytest.raises(pytest.xfail.Exception, match="not operational"):
        run(SIGN, Module(refuses={"C_SignEncryptUpdate": 0x80000001}))
