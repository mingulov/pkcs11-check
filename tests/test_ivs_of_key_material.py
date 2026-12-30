"""The tests of the older TLS derivations look whether the module really writes the IVs."""

from __future__ import annotations

import ctypes
from collections.abc import Callable
from typing import Any

import pytest

from pkcs11_check import classification as C  # noqa: N812
from pkcs11_check.raw.types_std import (
    CK_SSL3_KEY_MAT_OUT,
    CK_SSL3_KEY_MAT_PARAMS,
    CK_TLS12_KEY_MAT_PARAMS,
    CK_WTLS_KEY_MAT_OUT,
    CK_WTLS_KEY_MAT_PARAMS,
    CKM_TLS12_KEY_AND_MAC_DERIVE,
    CKM_WTLS_CLIENT_KEY_AND_MAC_DERIVE,
    CKM_WTLS_SERVER_KEY_AND_MAC_DERIVE,
    CKR_OK,
)
from pkcs11_check.testcases import test_ssl3, test_tls12, test_wtls
from tests._fake_token import FakeToken

_WTLS = (int(CKM_WTLS_CLIENT_KEY_AND_MAC_DERIVE), int(CKM_WTLS_SERVER_KEY_AND_MAC_DERIVE))


class _Token(FakeToken):
    """Gives two keys and the IVs back. ``bugs`` say what it does with the IVs."""

    calls = 0

    def _new(self) -> int:
        self._next_handle += 1
        self.objects[self._next_handle] = {}
        return self._next_handle

    def _write(self, address: Any, size: int) -> None:
        right = bytes(size) if "zeros" in self.bugs else bytes(range(1, size + 1))
        if "never" in self.bugs:
            right = b""
        elif "all but the last byte" in self.bugs:
            right = right[:-1]
        elif "another each time" in self.bugs:
            right = right[:-1] + bytes([self.calls])
        ctypes.memmove(address, right, len(right))

    def C_DeriveKey(  # noqa: N802
        self, _sh: int, mech: Any, _base: int, _tmpl: Any, _count: int, _out: Any
    ) -> int:
        self.calls += 1
        number, address = int(mech._obj.mechanism), mech._obj.pParameter
        if number in _WTLS:
            wtls = ctypes.cast(address, ctypes.POINTER(CK_WTLS_KEY_MAT_PARAMS))[0]
            out = ctypes.cast(wtls.pReturnedKeyMaterial, ctypes.POINTER(CK_WTLS_KEY_MAT_OUT))[0]
            out.hMacSecret, out.hKey = self._new(), self._new()
            self._write(out.pIV, wtls.ulIVSizeInBits // 8)
            return int(CKR_OK)
        is_new = number == CKM_TLS12_KEY_AND_MAC_DERIVE
        kind = CK_TLS12_KEY_MAT_PARAMS if is_new else CK_SSL3_KEY_MAT_PARAMS
        params = ctypes.cast(address, ctypes.POINTER(kind))[0]
        both = ctypes.cast(params.pReturnedKeyMaterial, ctypes.POINTER(CK_SSL3_KEY_MAT_OUT))[0]
        both.hClientKey, both.hServerKey = self._new(), self._new()
        for each in (both.pIVClient, both.pIVServer):
            self._write(each, params.ulIVSizeInBits // 8)
        return int(CKR_OK)


_TESTS: dict[str, Callable[[Any], None]] = {
    "SSL3": test_ssl3.TestSSL3KeyAndMacDerive().test_derive_key_material,
    "TLS": test_tls12.TestTLS10PreMasterKeyGen().test_tls_key_and_mac_derive,
    "TLS12": test_tls12.TestTLS12KeyAndMacDerive().test_key_and_mac_derive,
    "WTLS server": test_wtls.TestWTLSKeyAndMacDerive().test_server_key_and_mac_derive,
    "WTLS client": test_wtls.TestWTLSKeyAndMacDerive().test_client_key_and_mac_derive,
}


@pytest.fixture(autouse=True)
def _no_records() -> Any:
    C.clear()
    yield
    C.clear()


@pytest.mark.parametrize("name", _TESTS)
@pytest.mark.parametrize("bug", ("", "zeros"))
def test_each_value_that_is_written_is_taken(name: str, bug: str) -> None:
    """An IV of zeros is a value like any other: nothing here says what the right one is."""
    token = _Token(bug)
    _TESTS[name](token)
    assert C.get_records() == []
    assert not token.objects


@pytest.mark.parametrize("name", _TESTS)
@pytest.mark.parametrize(
    ("bug", "text"),
    [
        ("never", r"the IV: CKR_OK, but \d+ of \d+ bytes were not written"),
        ("all but the last byte", r"the IV: CKR_OK, but 1 of \d+ bytes were not written"),
        ("another each time", "the IV: two calls with the same input gave two values"),
    ],
)
def test_a_missing_iv_is_a_failure(name: str, bug: str, text: str) -> None:
    token = _Token(bug)
    with pytest.raises(pytest.fail.Exception, match=text):
        _TESTS[name](token)
    assert {record.reason for record in C.get_records()} == {"wrong_result"}
    assert not token.objects
