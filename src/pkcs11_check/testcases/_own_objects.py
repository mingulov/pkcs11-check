"""Session objects that each have a label of their own, for the tests of object handles.

A module may give the number of a dead object to a new one, so neither an equal number nor
CKR_OK proves a mistake. What does is the content: a label that only one object has, or a
ciphertext that only one key makes.
"""

from __future__ import annotations

import ctypes
import secrets
from collections.abc import Callable, Iterable, Iterator
from ctypes import byref
from dataclasses import dataclass, field
from typing import Any

import pytest

from pkcs11_check.classification import record_as, xfail_as
from pkcs11_check.compliance import ComplianceLevel, note
from pkcs11_check.raw.pack import PackedMechanism, mech_simple
from pkcs11_check.raw.recipes import (
    create_object,
    gen_aes_key,
    gen_ec_keypair,
    gen_rsa_keypair,
    gen_secret_key,
    to_ubyte_buf,
)
from pkcs11_check.raw.rv import CkrAssertionError, ckr_name
from pkcs11_check.raw.types_std import (
    CK_ATTRIBUTE,
    CK_ULONG,
    CKA_CLASS,
    CKA_DECRYPT,
    CKA_ENCRYPT,
    CKA_KEY_TYPE,
    CKA_LABEL,
    CKA_PRIVATE,
    CKA_SIGN,
    CKA_TOKEN,
    CKA_VALUE,
    CKA_VALUE_LEN,
    CKA_VERIFY,
    CKK_AES,
    CKK_GENERIC_SECRET,
    CKM_GENERIC_SECRET_KEY_GEN,
    CKM_SHA256_HMAC,
    CKO_DATA,
    CKO_SECRET_KEY,
    CKR_DEVICE_ERROR,
    CKR_FUNCTION_FAILED,
    CKR_FUNCTION_NOT_SUPPORTED,
    CKR_GENERAL_ERROR,
    CKR_OK,
    CKR_OPERATION_NOT_INITIALIZED,
    CKR_STATE_UNSAVEABLE,
)
from pkcs11_check.testcases._block_cipher import block_cipher_or_skip
from pkcs11_check.testcases._error_tuples import NO_ROOM_RVS
from pkcs11_check.testcases._unjudged_refusal import is_clean_refusal
from pkcs11_check.testcases.conftest import skip_refused

P256 = bytes.fromhex("06082a8648ce3d030107")
DATA, SECRET, PAIR = "data object", "secret key", "key pair"
_NO_REASON_RVS = (CKR_FUNCTION_FAILED, CKR_GENERAL_ERROR, CKR_DEVICE_ERROR)
#: One block, so that every mode of a block cipher takes it.
_BLOCK = bytes(range(16))


def new_label() -> bytes:
    """A label that nobody else uses: an object with it is the one that was made with it."""
    return b"p11check-" + secrets.token_hex(8).encode()


@dataclass(frozen=True)
class Own:
    """An object that a test made, and what tells it from every other one."""

    handle: int
    label: bytes
    what: str


@dataclass(frozen=True)
class KeyWork:
    """An operation whose result depends on the secret key."""

    name: str
    mechanism: Callable[[], PackedMechanism]
    #: Of the secret keys that can do it.
    generate: Callable[[Any, int, dict[Any, Any]], int]
    key_type: int
    uses: tuple[int, ...]

    def start(self, raw: Any, session: int, key: int) -> int:
        init = getattr(raw, f"C_{self.name}Init")
        return int(init(session, self.mechanism().byref(), key))

    def finish(self, raw: Any, session: int) -> tuple[int, bytes]:
        """The answer and the result for the one block of data."""
        out, size = (ctypes.c_ubyte * 128)(), CK_ULONG(128)
        do = getattr(raw, f"C_{self.name}")
        rv = int(do(session, to_ubyte_buf(_BLOCK), len(_BLOCK), out, byref(size)))
        return rv, bytes(out[: min(size.value, 128)]) if rv == CKR_OK else b""


def _aes(raw: Any, session: int, attrs: dict[Any, Any]) -> int:
    return gen_aes_key(raw, session, 256, attrs)


def _generic(raw: Any, session: int, attrs: dict[Any, Any]) -> int:
    return gen_secret_key(raw, session, CKM_GENERIC_SECRET_KEY_GEN, {CKA_VALUE_LEN: 32, **attrs})


def mac_work(rs: Any) -> KeyWork | None:
    if not rs.has_mechanism("SHA256_HMAC"):
        return None
    uses = int(CKA_SIGN), int(CKA_VERIFY)
    kind = int(CKK_GENERIC_SECRET)
    return KeyWork("Sign", lambda: mech_simple(CKM_SHA256_HMAC), _generic, kind, uses)


def cipher_work(rs: Any, name: str = "Encrypt") -> KeyWork | None:
    try:
        cipher = block_cipher_or_skip(rs)
    except pytest.skip.Exception:
        return None
    uses = int(CKA_ENCRYPT), int(CKA_DECRYPT)
    return KeyWork(name, cipher.packed, _aes, int(CKK_AES), uses)


@dataclass
class OwnObjects:
    """Makes objects of every kind that the module offers."""

    rs: Any
    private: bool | None = None
    token: bool = False
    #: What its secret keys can do: encrypt, or else make a MAC.
    work: KeyWork | None = None
    #: The kinds that the module refused, with its answer.
    refused: dict[str, CkrAssertionError] = field(default_factory=dict)
    full: bool = False
    kinds_made: set[str] = field(default_factory=set)
    #: Where the labels come from, if somebody else has to know them.
    labels: Iterator[bytes] | None = None
    _imports: bool = False

    def __post_init__(self) -> None:
        self.work = self.work or cipher_work(self.rs) or mac_work(self.rs)

    def _label(self) -> bytes:
        return new_label() if self.labels is None else next(self.labels)

    def _attributes(self, label: bytes) -> dict[Any, Any]:
        own: dict[Any, Any] = {CKA_TOKEN: self.token, CKA_LABEL: label}
        if self.private is not None:
            own[CKA_PRIVATE] = self.private
        return own

    def _data(self) -> list[Own]:
        label = self._label()
        attrs = {CKA_CLASS: CKO_DATA, **self._attributes(label), CKA_VALUE: label}
        return [Own(create_object(self.rs.raw, self.rs.sh, attrs), label, DATA)]

    def _secret(self) -> list[Own]:
        label, work = self._label(), self.work
        raw, sh = self.rs.raw, self.rs.sh
        attrs = self._attributes(label) | dict.fromkeys(work.uses if work else (), True)
        kind = work.key_type if work else int(CKK_GENERIC_SECRET)
        if not self._imports:
            try:
                make = work.generate if work else _generic
                return [Own(make(raw, sh, attrs), label, SECRET)]
            except CkrAssertionError as exc:
                if exc.rv in NO_ROOM_RVS or not is_clean_refusal(exc):
                    raise
        value = {CKA_CLASS: CKO_SECRET_KEY, CKA_KEY_TYPE: kind, CKA_VALUE: secrets.token_bytes(32)}
        handle = create_object(raw, sh, value | attrs)
        self._imports = True
        return [Own(handle, label, SECRET)]

    def _pair(self) -> list[Own]:
        public, private = (self._attributes(self._label()) for _ in range(2))
        public.pop(CKA_PRIVATE, None)  # a public key is what everybody may see
        if self.private is False:
            del private[CKA_PRIVATE]  # and a token may want its private keys to be private
        raw, sh = self.rs.raw, self.rs.sh
        if self.rs.has_mechanism("EC_KEY_PAIR_GEN"):
            made = gen_ec_keypair(raw, sh, P256, public, private)
        else:
            made = gen_rsa_keypair(raw, sh, 2048, public_attrs=public, private_attrs=private)
        names = "public key", "private key"
        labels = public[CKA_LABEL], private[CKA_LABEL]
        return [Own(*each) for each in zip(made, labels, names, strict=True)]

    def make(self, kinds: Iterable[str]) -> list[Own]:
        """One object of each of ``kinds``, the two of a key pair, without what is not offered.

        The first refusal is raised if the module offers none of them.
        """
        makers = {DATA: self._data, SECRET: self._secret, PAIR: self._pair}
        made: list[Own] = []
        for kind in kinds:
            if self.full or kind in self.refused:
                continue
            try:
                made += makers[kind]()
                self.kinds_made.add(kind)
            except CkrAssertionError as exc:
                if exc.rv in NO_ROOM_RVS:
                    self.full = True
                    note(
                        f"the token has no room for more objects ({ckr_name(exc.rv)})",
                        ComplianceLevel.STANDARD,
                    )
                elif is_clean_refusal(exc):
                    self.refused[kind] = exc
                elif kind in self.kinds_made and exc.rv in _NO_REASON_RVS:
                    self.full = True
                    # The objects made so far are enough for the question of the test.
                    record_as(
                        "honest_deviation",
                        label="many objects at once",
                        operation=exc.operation or exc.called,
                        inherit_mechanism=False,
                        expected=NO_ROOM_RVS,
                        actual=exc.rv,
                        summary=f"the module made a {kind} and refuses one more with "
                        f"{ckr_name(exc.rv)}, which gives no reason",
                    )
                else:
                    raise
        if not made and self.refused and not self.full and len(self.refused) == len(makers):
            raise next(iter(self.refused.values()))
        return made


def label_of(raw: Any, session: int, handle: int) -> tuple[int, bytes]:
    """The answer and the label for ``handle``, in one call that never asks again."""
    room = (ctypes.c_ubyte * 128)()
    wanted = (CK_ATTRIBUTE * 1)()
    wanted[0].type, wanted[0].ulValueLen = CKA_LABEL, len(room)
    wanted[0].pValue = ctypes.addressof(room)
    rv = int(raw.C_GetAttributeValue(session, handle, wanted, 1))
    size = int(wanted[0].ulValueLen)
    return rv, bytes(room[:size]) if rv == CKR_OK and size <= len(room) else b""


@dataclass
class InParts:
    """An operation with two blocks of data, one after the other."""

    rs: Any
    #: "Sign", "Encrypt" or "Decrypt".
    operation: str

    def _call(self, step: str, *data: Any) -> tuple[int, bytes]:
        out, size = (ctypes.c_ubyte * 128)(), CK_ULONG(128)
        gives = () if (self.operation, step) == ("Sign", "Update") else (out, byref(size))
        rv = int(getattr(self.rs.raw, f"C_{self.operation}{step}")(self.rs.sh, *data, *gives))
        return rv, bytes(out[: min(size.value, 128)]) if gives and rv == CKR_OK else b""

    def update(self) -> bytes:
        rv, out = self._call("Update", to_ubyte_buf(bytes(range(16))), 16)
        if rv != CKR_OK:
            function = f"C_{self.operation}Update"
            why = f"the module does not take the data in parts: {ckr_name(rv)}"
            skip_refused(rv, why, label="operation in parts", operation=function)
        return out

    def rest(self) -> bytes:
        """The rest of the result, or nothing if the module refuses to go on."""
        rv, first = self._call("Update", to_ubyte_buf(bytes(range(16, 32))), 16)
        if rv != CKR_OK:
            return b""
        rv, last = self._call("Final")
        return first + last if rv == CKR_OK else b""

    def whole(self, work: KeyWork, key: int) -> bytes:
        """The result of an operation that nothing disturbs, or nothing."""
        if work.start(self.rs.raw, self.rs.sh, key) != CKR_OK:
            return b""
        first = self.update()
        rest = self.rest()
        return first + rest if rest else b""

    def save(self) -> bytes:
        function, room = "C_GetOperationState", (ctypes.c_ubyte * 65_536)()
        if function not in self.rs.raw.available_function_names():
            pytest.skip(f"{function} is not in the function list")
        size = CK_ULONG(len(room))
        rv = int(self.rs.raw.C_GetOperationState(self.rs.sh, room, byref(size)))
        if rv == CKR_OPERATION_NOT_INITIALIZED:
            xfail_as(
                "nonspec_reject",
                label="state of an operation",
                operation=function,
                inherit_mechanism=False,
                expected=(CKR_STATE_UNSAVEABLE, CKR_FUNCTION_NOT_SUPPORTED),
                actual=rv,
                summary=f"{function} says that no operation is active, but C_{self.operation}Init "
                f"and C_{self.operation}Update started one",
            )
        if rv != CKR_OK:
            why = f"the module does not save this operation: {ckr_name(rv)}"
            skip_refused(rv, why, label="state of an operation", operation=function)
        return bytes(room[: min(size.value, len(room))])

    def restore(self, state: bytes, key: int) -> int:
        keys = (0, key) if self.operation == "Sign" else (key, 0)
        restore = self.rs.raw.C_SetOperationState
        return int(restore(self.rs.sh, to_ubyte_buf(state), len(state), *keys))
