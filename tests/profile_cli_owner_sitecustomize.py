"""Exact inert diagnostic shim. This task fixture can never load a library."""

import ctypes
import json
import os
from pathlib import Path

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

from pkcs11_check.raw import types_std as ck
from pkcs11_check.raw.api import RawPKCS11

PROOF = Path(os.environ["P11_INERT_MODULE"])
TRACE = Path(os.environ["P11_INERT_TRACE"])
EXPECTED = b"profile exact CTS and SHA stub, not an executable module\n"


def scalar(x):
    return int(getattr(x, "value", x))


def emit(name, **detail):
    with TRACE.open("a", encoding="utf-8") as f:
        f.write(json.dumps({"pid": os.getpid(), "call": name, **detail}, sort_keys=True) + "\n")


class Fake(RawPKCS11):
    def _load_from_lib(self, path, *, interface="auto"):
        assert Path(path).resolve() == PROOF.resolve() and PROOF.read_bytes() == EXPECTED
        assert interface == "2.40"
        self._interface_version = "2.40"
        self._state = {}
        self._values = {}
        self._next = 0
        names = (
            "C_Initialize C_Finalize C_GetInfo C_GetSlotList C_GetSlotInfo C_GetTokenInfo "
            "C_GetMechanismList C_GetMechanismInfo C_OpenSession C_GetSessionInfo C_CloseSession "
            "C_CreateObject C_DestroyObject C_EncryptInit C_Encrypt C_Login C_Logout "
            "C_CloseAllSessions C_InitToken"
        ).split()
        self._selected_function_list_names = set(names)
        self._funcs = {n: (lambda *a, _n=n: self.dispatch(_n, *a)) for n in names}
        emit("fixture.fake_raw_factory", interface=interface)

    def dispatch(self, name, *a):
        if name in {"C_Login", "C_Logout", "C_CloseAllSessions", "C_InitToken"}:
            raise AssertionError("Unsafe call unexpectedly reached synthetic callback: " + name)
        info = {}
        if name == "C_GetInfo":
            a[0]._obj.cryptokiVersion.major = 2
            a[0]._obj.cryptokiVersion.minor = 40
            a[0]._obj.libraryDescription[:] = b"inert synthetic".ljust(32)
        elif name == "C_GetSlotList":
            assert scalar(a[0]) == 1
            if a[1] is not None:
                a[1][0] = 17
            a[2]._obj.value = 1
        elif name == "C_GetMechanismList":
            assert scalar(a[0]) == 17
            if a[1] is not None:
                a[1][0] = ck.CKM_AES_CTS
                a[1][1] = ck.CKM_SHA256
            a[2]._obj.value = 2
        elif name == "C_GetMechanismInfo":
            if a[1] == ck.CKM_AES_CTS:
                a[2]._obj.flags = ck.CKF_ENCRYPT
                a[2]._obj.ulMinKeySize = 16
                a[2]._obj.ulMaxKeySize = 16
            else:
                a[2]._obj.flags = ck.CKF_DIGEST
        elif name == "C_OpenSession":
            assert scalar(a[0]) == 17 and scalar(a[1]) == ck.CKF_SERIAL_SESSION
            self._next += 1
            a[-1]._obj.value = self._next
            self._state[self._next] = {}
            info = dict(public_ro=True)
        elif name == "C_GetSessionInfo":
            assert scalar(a[0]) in self._state
            a[-1]._obj.slotID = 17
            a[-1]._obj.flags = ck.CKF_SERIAL_SESSION
            a[-1]._obj.state = ck.CKS_RO_PUBLIC_SESSION
        elif name == "C_CloseSession":
            assert not self._values
            del self._state[scalar(a[0])]
        elif name == "C_CreateObject":
            assert scalar(a[0]) in self._state
            attrs = ctypes.cast(a[1], ck.CK_ATTRIBUTE_PTR)
            attrs = {
                attrs[i].type: ctypes.string_at(attrs[i].pValue, attrs[i].ulValueLen)
                for i in range(scalar(a[2]))
            }
            assert attrs[ck.CKA_TOKEN] == attrs[ck.CKA_PRIVATE] == b"\x00"
            self._next += 1
            self._values[self._next] = attrs[ck.CKA_VALUE]
            a[-1]._obj.value = self._next
            info = dict(session_object=True, token=False, private=False)
        elif name == "C_DestroyObject":
            del self._values[scalar(a[1])]
        elif name == "C_EncryptInit":
            mech = a[1]._obj
            assert mech.mechanism == ck.CKM_AES_CTS
            assert mech.ulParameterLen == 16
            self._state[scalar(a[0])]["aes"] = (
                self._values[scalar(a[2])],
                ctypes.string_at(mech.pParameter, 16),
            )
        elif name == "C_Encrypt":
            key, iv = self._state[scalar(a[0])]["aes"]
            size = scalar(a[2])
            plain = ctypes.string_at(a[1], size)
            assert size in {32, 33} and a[-1]._obj.value >= size
            encryptor = Cipher(algorithms.AES(key), modes.CBC(iv)).encryptor()
            padded = plain + bytes((-size) % 16)
            c = encryptor.update(padded) + encryptor.finalize()
            answer = c[16:32] + c[:16] if size == 32 else c[:16] + c[32:48] + c[16:17]
            ctypes.memmove(a[-2], answer, size)
            a[-1]._obj.value = size
            info = dict(input_bytes=size)
        elif name == "C_Finalize":
            assert not self._values and not self._state
        emit(name, **info)
        return ck.CKR_OK


RawPKCS11.from_lib = classmethod(
    lambda cls, lib_path, interface="auto": Fake(lib_path=lib_path, interface=interface)
)
