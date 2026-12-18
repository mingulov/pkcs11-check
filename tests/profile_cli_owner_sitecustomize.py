"""Exact inert diagnostic shim. This task fixture can never load a library."""

import ctypes
import json
import os
import sys
from pathlib import Path

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

from pkcs11_check.raw import types_std as ck
from pkcs11_check.raw.api import RawPKCS11

PROOF = Path(os.environ["P11_INERT_MODULE"])
TRACE = Path(os.environ["P11_INERT_TRACE"])
EXPECTED = b"profile exact CTS and SHA stub, not an executable module\n"
USER = b"fixture-correct-not-an-actual-pin"
WRONG = b"fixture-rejected-not-an-actual-pin"
SO = b"fixture-so-forbidden-not-an-actual-pin"
MODE = os.environ.get("P11_INERT_AUTH_MODE", "public")
if MODE == "worker-raised" and "pytest" in sys.orig_argv:
    # Mimic a developer's inherited pytest addopts in the isolated worker.
    os.environ["PYTEST_ADDOPTS"] = os.environ.get("PYTEST_ADDOPTS", "") + " --showlocals"


def scalar(x):
    return int(getattr(x, "value", x))


def emit(name, **detail):
    with TRACE.open("a", encoding="utf-8") as f:
        f.write(json.dumps({"pid": os.getpid(), "call": name, **detail}, sort_keys=True) + "\n")


class Fake(RawPKCS11):
    def _load_from_lib(self, path, *, interface="auto"):
        assert Path(path).resolve() == PROOF.resolve() and PROOF.read_bytes() == EXPECTED
        assert interface == "2.40"
        assert all(
            sentinel not in os.fsencode(arg) for sentinel in (USER, WRONG, SO) for arg in sys.argv
        ), "A child argv received a synthetic secret"
        assert not any(
            key.upper() == "P11TEST_SO_PIN" and value for key, value in os.environ.items()
        ), "Child inherited an SO credential"
        self._interface_version = "2.40"
        self._probe = Path(sys.argv[0]).name == "doctor_probe.py"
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
        emit(
            "fixture.fake_raw_factory",
            interface=interface,
            role="login_preflight" if self._probe else "native",
        )

    def dispatch(self, name, *a):
        if name in {"C_CloseAllSessions", "C_InitToken"}:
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
            self._state[self._next] = {"user": self._probe and MODE == "borrowed"}
            info = dict(public_ro=True)
        elif name == "C_GetSessionInfo":
            assert scalar(a[0]) in self._state
            a[-1]._obj.slotID = 17
            a[-1]._obj.flags = ck.CKF_SERIAL_SESSION
            user = self._state[scalar(a[0])]["user"]
            a[-1]._obj.state = ck.CKS_RO_USER_FUNCTIONS if user else ck.CKS_RO_PUBLIC_SESSION
            info = dict(user=user)
        elif name == "C_Login":
            assert MODE != "public" and scalar(a[1]) == ck.CKU_USER
            state = self._state[scalar(a[0])]
            assert not state["user"], "Attempted login to preexisting authenticated state"
            expected = WRONG if MODE == "wrong" else USER
            assert ctypes.string_at(a[2], scalar(a[3])) == expected
            rv = {
                "wrong": ck.CKR_PIN_INCORRECT,
                "locked": ck.CKR_PIN_LOCKED,
                "already": ck.CKR_USER_ALREADY_LOGGED_IN,
            }.get(MODE, ck.CKR_OK)
            if MODE == "worker-raised" and not self._probe:
                emit(name, terminal="uncertain")
                raise RuntimeError("unexpected fixture authentication exception: " + USER.decode())
            if MODE in {"worker-lost", "worker-lost-empty"} and not self._probe:
                emit(name, terminal="lost")
                # Only this inert disposable child, never a real provider.
                os._exit(5 if MODE == "worker-lost-empty" else 79)

            if MODE == "worker-refused" and not self._probe:
                rv = ck.CKR_PIN_INCORRECT
            if rv == ck.CKR_OK:
                state["user"] = True
                state["own"] = True
            emit(name, rv=int(rv), user_type=int(ck.CKU_USER))
            return rv
        elif name == "C_Logout":
            state = self._state[scalar(a[0])]
            assert state.pop("own", False) and state["user"], "Attempted unowned logout"
            state["user"] = False
        elif name == "C_CloseSession":
            assert not self._values
            assert not self._state[scalar(a[0])].get("own")
            del self._state[scalar(a[0])]
        elif name == "C_CreateObject":
            assert self._state[scalar(a[0])]["user"] == (MODE != "public")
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
            key = self._values[scalar(a[2])]
            if MODE == "nonauth-failed" and len(key) == 16:
                emit(name, rv=int(ck.CKR_GENERAL_ERROR))
                return ck.CKR_GENERAL_ERROR
            self._state[scalar(a[0])]["aes"] = (
                key,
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
