"""A module for the tests of ``pkcs11-check scenario``: Python functions, no shared library.

As a script it is the child process of the command with this module instead of a real one.
"""

from __future__ import annotations

import os
import sys
import time
from typing import Any

from pkcs11_check.raw import types_std as std
from pkcs11_check.raw.metadata_std import FUNCTION_SIGNATURES

SLOTS = (7, 9)
PIN = b"correct-horse"
SECRET = bytes(range(0x40, 0x60))
OK = int(std.CKR_OK)


class ScenarioModule:
    """Two tokens. Searches answer with `searches`, one entry for each C_FindObjects."""

    interface_version = "3.2"

    def __init__(self) -> None:
        self.log: list[tuple[str, tuple[Any, ...]]] = []
        self.searches: list[list[int]] = [[1001], [2002]]
        self.returns: dict[str, int] = {}
        self.absent: set[str] = set()
        self.behaviour: dict[str, str] = {}
        #: The sizes of the buffers in all reads of attributes.
        self.asked: list[int] = []
        #: What an object answers for an attribute other than its label.
        self.attributes: dict[int, bytes] = {}
        self.labels = {1001: b"public", 2002: b"private"}
        self.state = int(std.CKS_RW_PUBLIC_SESSION)
        self.session_slot = SLOTS[0]
        self.mechanisms = [int(std.CKM_SHA256), int(std.CKM_AES_ECB)]
        self.signature = b"\x05" * 8
        self.claimed_length: int | None = None
        self.next_handle = 5000

    def available_function_names(self) -> frozenset[str]:
        return frozenset(FUNCTION_SIGNATURES) - self.absent

    def calls(self, name: str) -> list[tuple[Any, ...]]:
        return [arguments for called, arguments in self.log if called == name]

    def __getattr__(self, name: str) -> Any:
        if not name.startswith("C_"):
            raise AttributeError(name)

        def call(*arguments: Any) -> int:
            assert len(arguments) == len(FUNCTION_SIGNATURES[name]), name
            self.log.append((name, arguments))
            if (what := self.behaviour.get(name)) is not None:
                _misbehave(what)
                return int(std.CKR_GENERAL_ERROR)
            if name in self.returns:
                return self.returns[name]
            return int(getattr(self, f"_{name[2:]}", lambda *_: OK)(*arguments))

        return call

    def _GetSlotList(self, _: int, slots: Any, count: Any) -> int:  # noqa: N802
        return _fill(slots, count, SLOTS)

    def _GetMechanismList(self, _: int, kinds: Any, count: Any) -> int:  # noqa: N802
        return _fill(kinds, count, self.mechanisms)

    def _GetTokenInfo(self, _: int, info: Any) -> int:  # noqa: N802
        info._obj.label = tuple(PIN.ljust(32))
        info._obj.flags = int(std.CKF_RNG)
        return OK

    def _OpenSession(self, slot: int, _f: int, _a: Any, _n: Any, session: Any) -> int:  # noqa: N802
        self.session_slot = slot
        session._obj.value = 41
        return OK

    def _GetSessionInfo(self, _: int, info: Any) -> int:  # noqa: N802
        info._obj.slotID = self.session_slot
        info._obj.state = self.state
        info._obj.flags = int(std.CKF_SERIAL_SESSION | std.CKF_RW_SESSION)
        return OK

    def _Login(self, _: int, _user: int, pin: Any, length: int) -> int:  # noqa: N802
        return OK if bytes(pin[:length]) == PIN else int(std.CKR_PIN_INCORRECT)

    def _FindObjects(self, _: int, handles: Any, most: int, count: Any) -> int:  # noqa: N802
        found = self.searches.pop(0)[:most]
        for place, handle in enumerate(found):
            handles[place] = handle
        count._obj.value = len(found)
        return OK

    def _GetAttributeValue(self, _: int, handle: int, attributes: Any, count: int) -> int:  # noqa: N802
        for each in attributes[:count]:
            self.asked.append(int(each.ulValueLen))
            value = self.attributes.get(each.type, SECRET)
            if each.type == std.CKA_LABEL:
                value = self.labels.get(handle, b"")
            if each.pValue:
                std.ctypes.memmove(each.pValue, value, min(len(value), each.ulValueLen))
            each.ulValueLen = len(value)
        return OK

    def _Sign(self, _: int, _d: Any, _n: int, out: Any, length: Any) -> int:  # noqa: N802
        if out is not None:
            out[: len(self.signature)] = list(self.signature)
        length._obj.value = self.claimed_length or len(self.signature)
        return OK

    def _new_object(self, *arguments: Any) -> int:
        self.next_handle += 1
        arguments[-1]._obj.value = self.next_handle
        return OK

    _CreateObject = _CopyObject = _GenerateKey = _new_object
    _UnwrapKey = _DeriveKey = _EncapsulateKey = _DecapsulateKey = _new_object
    _UnwrapKeyAuthenticated = _new_object

    def _GenerateKeyPair(self, *arguments: Any) -> int:  # noqa: N802
        self._new_object(*arguments[:-1])
        return self._new_object(*arguments)


def _fill(array: Any, count: Any, values: Any) -> int:
    if array is not None:
        if len(array) < len(values):
            count._obj.value = len(values)
            return int(std.CKR_BUFFER_TOO_SMALL)
        array[: len(values)] = list(values)
    count._obj.value = len(values)
    return OK


def _misbehave(what: str) -> None:
    if what == "abort":
        os.abort()
    if what == "exit":
        os._exit(0)
    if what == "hang":
        time.sleep(600)
    if what == "raise":
        raise RuntimeError(f"text with {PIN.decode()}")


def main(arguments: list[str]) -> int:
    from pkcs11_check.scenario import worker

    module = ScenarioModule()
    module.behaviour = dict(each.split("=") for each in arguments[0].split(",") if each)
    if module.behaviour.pop("label", "") == "long":
        module.labels = dict.fromkeys(module.labels, b"a" + b"x" * 99)
    if module.behaviour.pop("search", "") == "empty":
        module.searches = [[1001], []]
    return worker.main(arguments[1:], load=lambda *_: module)


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
