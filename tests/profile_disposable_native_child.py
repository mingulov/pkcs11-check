"""Test-only stand-in for signed-vectors / owner admission, no native library."""

from __future__ import annotations

import ctypes
import hashlib
import json
import sys
from collections import Counter
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from pkcs11_check import fixtures
from pkcs11_check.raw import types_std as ck
from pkcs11_check.raw.api import RawPKCS11

_ROOT, _MODULE, _RECEIPT, _LOG, _ATTEMPTS = map(Path, sys.argv[1:6])
_MODE = sys.argv[6]
_CALLS: Counter[str] = Counter()
_TRACE: dict[str, list[str]] = {}
_CURRENT: str | None = None
_MECHANISMS = sorted(
    {int(v) for k, v in vars(ck).items() if k.startswith("CKM_") and isinstance(v, int)}
)
_OPEN: set[int] = set()
_HANDLES: dict[int, int] = {}
_VALUES: dict[int, bytes] = {}
_DIGESTS: dict[int, Any] = {}


class InertRaw(RawPKCS11):
    def _load_from_lib(self, path: str, *, interface: str = "auto") -> None:
        assert Path(path) == _MODULE and interface == "2.40"
        names = {
            "C_GetSlotList",
            "C_GetSessionInfo",
            "C_OpenSession",
            "C_CloseSession",
            "C_GetMechanismList",
            "C_GetMechanismInfo",
            "C_CreateObject",
            "C_DestroyObject",
            "C_EncryptInit",
            "C_Encrypt",
            "C_DecryptInit",
            "C_Decrypt",
            "C_SignInit",
            "C_Sign",
            "C_SignUpdate",
            "C_SignFinal",
            "C_VerifyInit",
            "C_Verify",
            "C_WrapKey",
            "C_UnwrapKey",
            "C_DeriveKey",
            "C_GenerateKey",
            "C_GetAttributeValue",
            "C_DigestInit",
            "C_DigestUpdate",
            "C_DigestKey",
            "C_DigestFinal",
            "C_Finalize",
            "C_Login",
            "C_Logout",
            "C_InitToken",
            "C_CloseAllSessions",
        }
        self._interface_version = "2.40"
        self._selected_function_list_names = names
        self._funcs = {name: self._stub(name) for name in names}

    def _stub(self, name: str) -> Any:
        def dispatch(*args: Any) -> int:
            _CALLS[name] += 1
            if _CURRENT is not None:
                _TRACE[_CURRENT].append(name)
            if name in {"C_Login", "C_Logout", "C_InitToken", "C_CloseAllSessions"}:
                assert False, f"Unexpected call: {name}"
            if name == "C_GetSlotList":
                assert args[0] == 1
                if args[1] is not None:
                    args[1][0] = 27
                args[2]._obj.value = 1
            elif name == "C_OpenSession":
                assert args[0] == 27 and args[1] == ck.CKF_SERIAL_SESSION
                handle = 100 + _CALLS[name]
                args[-1]._obj.value = handle
                _OPEN.add(handle)
            elif name == "C_GetSessionInfo":
                assert args[0] in _OPEN
                info = args[1]._obj
                info.slotID = 27
                info.flags = ck.CKF_SERIAL_SESSION
                info.state = (
                    ck.CKS_RO_USER_FUNCTIONS if _MODE == "logged-in" else ck.CKS_RO_PUBLIC_SESSION
                )
            elif name == "C_CloseSession":
                _OPEN.remove(args[0])
                _DIGESTS.pop(args[0], None)
                assert not _HANDLES or args[0] not in _HANDLES.values()
                if _MODE == "close-failed":
                    return ck.CKR_GENERAL_ERROR
            elif name == "C_GetMechanismList":
                assert args[0] == 27
                supported = [
                    m for m in _MECHANISMS if not (_MODE == "unadvertised" and m == ck.CKM_AES_CTS)
                ]
                if args[1] is not None:
                    args[1][: len(supported)] = supported
                args[2]._obj.value = len(supported)
            elif name in {"C_CreateObject", "C_DeriveKey", "C_UnwrapKey", "C_GenerateKey"}:
                assert args[0] in _OPEN
                bounds = {
                    "C_CreateObject": (1, 2),
                    "C_DeriveKey": (3, 4),
                    "C_UnwrapKey": (5, 6),
                    "C_GenerateKey": (2, 3),
                }
                ptr, count = bounds[name]
                attrs = ctypes.cast(args[ptr], ck.CK_ATTRIBUTE_PTR)
                for field in (ck.CKA_TOKEN, ck.CKA_PRIVATE):
                    entries = [attrs[i] for i in range(args[count]) if attrs[i].type == field]
                    assert len(entries) == 1
                    assert not ctypes.cast(
                        entries[0].pValue, ctypes.POINTER(ck.CK_BBOOL)
                    ).contents.value
                handle = 1000 + sum(_CALLS.values())
                args[-1]._obj.value = handle
                _HANDLES[handle] = args[0]
                if _MODE.startswith("digest-") and name == "C_CreateObject":
                    key_values = [
                        attrs[i] for i in range(args[count]) if attrs[i].type == ck.CKA_VALUE
                    ]
                    assert len(key_values) == 1
                    entry = key_values[0]
                    _VALUES[handle] = ctypes.string_at(entry.pValue, entry.ulValueLen)
                    assert _VALUES[handle] == bytes(range(16))

            elif name == "C_DestroyObject":
                assert _HANDLES.pop(args[1]) == args[0]
                _VALUES.pop(args[1], None)
            elif name in {"C_EncryptInit", "C_DecryptInit", "C_SignInit", "C_VerifyInit"}:
                assert _HANDLES[args[2]] == args[0]
            elif name in {"C_Encrypt", "C_Decrypt"}:
                size = args[-1]._obj
                if args[-2] is None:
                    size.value = args[2]
                else:
                    assert 0 <= size.value <= 512
                    ctypes.memset(args[-2], 0, size.value)
            elif name in {"C_Sign", "C_SignFinal", "C_WrapKey"}:
                return ck.CKR_FUNCTION_NOT_SUPPORTED
            elif name == "C_Verify":
                return ck.CKR_SIGNATURE_INVALID
            elif name == "C_DigestInit":
                assert args[0] in _OPEN and args[1]._obj.mechanism == ck.CKM_SHA256
                _DIGESTS[args[0]] = hashlib.sha256()
            elif name == "C_DigestUpdate":
                _DIGESTS[args[0]].update(ctypes.string_at(args[1], args[2]))
            elif name == "C_DigestKey":
                assert _HANDLES[args[1]] == args[0]
                if _MODE == "digest-indigestible":
                    return ck.CKR_KEY_INDIGESTIBLE
                _DIGESTS[args[0]].update(_VALUES[args[1]])
            elif name == "C_DigestFinal":
                data = _DIGESTS.pop(args[0]).digest()
                if _MODE == "digest-mismatch":
                    data = bytes(32)
                assert args[-1]._obj.value == len(data)
                ctypes.memmove(args[1], data, len(data))
            elif name == "C_GetAttributeValue":
                return ck.CKR_ATTRIBUTE_TYPE_INVALID
            elif name == "C_Finalize":
                assert not _OPEN and not _HANDLES
            return ck.CKR_OK

        return dispatch


def load_module(path: Path, interface: str) -> Any:
    assert _MODE != "hold", "No admission must not load even the inert module"
    _CALLS["synthetic_loader"] += 1
    return SimpleNamespace(raw=InertRaw(lib_path=str(path), interface=interface), reinit_count=0)


fixtures.load_module = load_module
argv = [
    "-c",
    str(_LOG.parent / "pytest.ini"),
    "--rootdir",
    str(_ROOT.parent),
    "-p",
    "pkcs11_check.plugin",
    "-p",
    "pytest_reportlog.plugin",
    "-p",
    "pytest_timeout",
    "--report-log",
    str(_LOG),
    "--p11-module",
    str(_MODULE),
    "--p11-interface",
    "2.40",
    "--p11-slot",
    "0",
    "-p",
    "no:cacheprovider",
    "--tb=short",
    "-q",
]
if _MODE != "hold":
    argv.extend(["--p11-profile-disposable-receipt", str(_RECEIPT)])
if _MODE in {"logged-in", "close-failed", "unadvertised"}:
    argv.append(str(_ROOT / "probe_cts.py") + "::test_aes_cts_variant[128]")
elif _MODE.startswith("digest-"):
    argv.append(str(_ROOT / "probe_digest_key.py"))
else:
    argv.extend(
        str(_ROOT / f"probe_{file}.py")
        for file in (
            "aes",
            "cts",
            "key_workflows",
            "mac",
            "sign",
            "verify",
        )
    )


class CaseCalls:
    def pytest_runtest_logstart(self, nodeid: str) -> None:
        global _CURRENT
        assert _CURRENT is None and nodeid not in _TRACE
        _CURRENT = nodeid
        _TRACE[nodeid] = []

    def pytest_runtest_logfinish(self, nodeid: str) -> None:
        global _CURRENT
        assert _CURRENT == nodeid
        _CURRENT = None


rc = pytest.main(argv, plugins=[CaseCalls()])
assert not _OPEN and not _HANDLES and not _VALUES and not _DIGESTS
_ATTEMPTS.write_text(json.dumps({"totals": _CALLS, "cases": _TRACE}))
raise SystemExit(int(rc))
