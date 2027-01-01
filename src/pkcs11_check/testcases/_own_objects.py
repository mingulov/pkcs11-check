"""Session objects that each have a label of their own, for the tests of object handles.

A module may give the number of a dead object to a new one, so neither an equal number nor
CKR_OK proves a mistake. What does is the content: a label that only one object has, or a
ciphertext that only one key makes.
"""

from __future__ import annotations

import ctypes
import secrets
import time
from collections import deque
from collections.abc import Callable, Container, Iterable, Iterator
from contextlib import contextmanager
from ctypes import byref
from dataclasses import dataclass, field
from typing import Any

import pytest

from pkcs11_check.classification import fail_as, record_as, xfail_as
from pkcs11_check.compliance import ComplianceLevel, note
from pkcs11_check.core.time_factor import stretched
from pkcs11_check.raw.pack import (
    PackedAttribute,
    PackedMechanism,
    attr_bytes,
    mech_simple,
    template,
)
from pkcs11_check.raw.recipes import (
    create_object,
    find_objects,
    gen_aes_key,
    gen_ec_keypair,
    gen_rsa_keypair,
    gen_secret_key,
    output_bytes,
    output_of,
    to_ubyte_buf,
)
from pkcs11_check.raw.rv import CkrAssertionError, ckr_name, gives_no_reason
from pkcs11_check.raw.same_object import read_or_none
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
    CKO_HW_FEATURE,
    CKO_MECHANISM,
    CKO_PROFILE,
    CKO_SECRET_KEY,
    CKR_ATTRIBUTE_SENSITIVE,
    CKR_ATTRIBUTE_TYPE_INVALID,
    CKR_BUFFER_TOO_SMALL,
    CKR_FUNCTION_NOT_SUPPORTED,
    CKR_KEY_HANDLE_INVALID,
    CKR_OBJECT_HANDLE_INVALID,
    CKR_OK,
    CKR_OPERATION_NOT_INITIALIZED,
    CKR_STATE_UNSAVEABLE,
)
from pkcs11_check.testcases._block_cipher import block_cipher_or_skip
from pkcs11_check.testcases._error_tuples import HANDLE_ERRORS, NO_ROOM_RVS
from pkcs11_check.testcases._object_labels import new_object_label
from pkcs11_check.testcases._unjudged_refusal import is_clean_refusal
from pkcs11_check.testcases.conftest import (
    CKO_DATA_NOT_SUPPORTED_RVS,
    classify_refusal,
    skip_refused,
)

P256 = bytes.fromhex("06082a8648ce3d030107")
DATA, SECRET, PAIR = "data object", "secret key", "key pair"
#: One block, so that every mode of a block cipher takes it.
_BLOCK = bytes(range(16))
#: The handle names no object.
NO_OBJECT = (CKR_OBJECT_HANDLE_INVALID, CKR_KEY_HANDLE_INVALID)
#: There is an object, but the module does not tell the label.
_LABEL_NOT_TOLD = (CKR_ATTRIBUTE_TYPE_INVALID, CKR_ATTRIBUTE_SENSITIVE, CKR_BUFFER_TOO_SMALL)
#: A search gives these only if it asks for their class.
_NOT_SEARCHED = [bytes(CK_ULONG(each)) for each in (CKO_HW_FEATURE, CKO_MECHANISM, CKO_PROFILE)]
#: More objects than this are not asked for their labels.
_MOST_OBJECTS = 4096
#: Nor for longer than this.
_MOST_SECONDS = stretched(5.0)


#: The last results of `new_label`, the newest first.
recent_labels: deque[bytes] = deque(maxlen=8)


def new_label() -> bytes:
    """A label that nobody else uses: an object with it is the one that was made with it."""
    recent_labels.appendleft(new_object_label().encode())
    return recent_labels[0]


@contextmanager
def data_object_needed() -> Iterator[None]:
    """For a test that needs a data object and is about something else: a refusal is a skip.

    "If a call to C_CreateObject cannot support the precise template supplied to it, it will
    fail" (PKCS#11 v3.2, 5.7.1). Some modules keep no data object that is private or on the
    token. test_data_objects.py and test_public_session_private_creation.py create both kinds,
    and there the refusal counts. An object like one that the module made before is no kind that
    it lacks.
    """
    try:
        yield
    except CkrAssertionError as exc:
        if exc.accepted_before or exc.rv not in CKO_DATA_NOT_SUPPORTED_RVS:
            raise
        pytest.skip(f"The module makes no data object like this: {ckr_name(exc.rv)}")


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
        return rv, output_of(f"C_{self.name}", rv, out, size.value)


def mac_work(rs: Any) -> KeyWork | None:
    if not rs.has_mechanism("SHA256_HMAC"):
        return None
    uses = int(CKA_SIGN), int(CKA_VERIFY)
    kind = int(CKK_GENERIC_SECRET)
    return KeyWork("Sign", lambda: mech_simple(CKM_SHA256_HMAC), kind, uses)


def cipher_work(rs: Any, name: str = "Encrypt") -> KeyWork | None:
    try:
        cipher = block_cipher_or_skip(rs)
    except pytest.skip.Exception:
        return None
    uses = int(CKA_ENCRYPT), int(CKA_DECRYPT)
    return KeyWork(name, cipher.packed, int(CKK_AES), uses)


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

    def _request(self, label: bytes) -> dict[Any, Any]:
        own: dict[Any, Any] = {CKA_TOKEN: self.token, CKA_LABEL: label}
        if self.private is not None:
            own[CKA_PRIVATE] = self.private
        return own

    def _data(self) -> list[Own]:
        label = self._label()
        attrs = {CKA_CLASS: CKO_DATA, **self._request(label), CKA_VALUE: label}
        return [Own(create_object(self.rs.raw, self.rs.sh, attrs), label, DATA)]

    def _secret(self) -> list[Own]:
        label, work = self._label(), self.work
        raw, sh = self.rs.raw, self.rs.sh
        wanted = self._request(label) | dict.fromkeys(work.uses if work else (), True)
        kind = work.key_type if work else int(CKK_GENERIC_SECRET)
        if not self._imports:
            try:
                if kind == CKK_AES:
                    handle = gen_aes_key(raw, sh, 256, wanted)
                else:
                    sized = {CKA_VALUE_LEN: 32, **wanted}
                    handle = gen_secret_key(raw, sh, CKM_GENERIC_SECRET_KEY_GEN, sized)
                return [Own(handle, label, SECRET)]
            except CkrAssertionError as exc:
                if exc.rv in NO_ROOM_RVS or not is_clean_refusal(exc):
                    raise
        value = {CKA_CLASS: CKO_SECRET_KEY, CKA_KEY_TYPE: kind, CKA_VALUE: secrets.token_bytes(32)}
        handle = create_object(raw, sh, value | wanted)
        self._imports = True
        return [Own(handle, label, SECRET)]

    def _pair(self) -> list[Own]:
        public, private = (self._request(self._label()) for _ in range(2))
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
                elif kind in self.kinds_made and gives_no_reason(exc.rv):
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


def hides_the_label(rv: int, label: bytes) -> bool:
    """Whether an answer of `label_of` is about an object, but does not say which one."""
    return rv in _LABEL_NOT_TOLD or (rv == CKR_OK and not label)


def is_of_nobody(raw: Any, session: int, handle: int, rv: int, label: bytes) -> bool:
    """Whether no object can have ``handle``, for which `label_of` gave ``rv`` and no ``label``.

    An object without a label, or one that hides it, may be one of the user. A search for all
    objects finds it then. The label is compared and not the number: a module may give every
    object a new handle in each search. On a slow module with many objects the time ends the
    search, and then nobody can tell.
    """
    if not hides_the_label(rv, label):
        return False
    if read_or_none(raw, session, handle, CKA_CLASS) in _NOT_SEARCHED:
        return False
    try:
        found = find_objects(raw, session, max_count=_MOST_OBJECTS)
    except CkrAssertionError:  # audit-ok: a side question; without a search nobody can tell
        return False
    if len(found) >= _MOST_OBJECTS:
        return False
    end = time.monotonic() + _MOST_SECONDS
    for each in found:
        if time.monotonic() > end or hides_the_label(*label_of(raw, session, each)):
            return False
    return True


def named(raw: Any, session: int, label: bytes, *more: PackedAttribute) -> list[int]:
    """The objects with this label, and with ``more``. Only these may be destroyed."""
    return list(dict.fromkeys(named_as_found(raw, session, label, *more)))


def named_as_found(raw: Any, session: int, label: bytes, *more: PackedAttribute) -> list[int]:
    """The same, with a handle twice if the search returned it twice.

    A module that ignores the template gives the objects of the user too, so each one has to
    show the label. One that shows no labels has to find nothing for a label that nobody uses,
    and then as many as before for this one: it may give each object in one search only.
    """

    def search(wanted: bytes) -> list[int]:
        return find_objects(raw, session, template(attr_bytes(CKA_LABEL, wanted), *more))

    found = search(label)
    told = {handle: label_of(raw, session, handle) for handle in dict.fromkeys(found)}
    hidden = [handle for handle, answer in told.items() if hides_the_label(*answer)]
    if hidden and (search(new_label()) or len(search(label)) != len(told)):
        hidden = []
    return [h for h in found if told[h] == (CKR_OK, label) or h in hidden]


def note_reused_number(what: str) -> None:
    """The number of a dead object belongs to another one now, which the standard allows."""
    note(
        f"handle number reused: {what}",
        ComplianceLevel.STANDARD,
        reference="PKCS#11 object handles",
    )


def is_free_or_ours(
    raw: Any, session: int, handle: int, labels: Container[bytes], what: str
) -> bool:
    """Ask before a call that uses, changes or destroys an object by the handle of a dead one.

    A module may give the number to any other object, also to a key of the user that a login or
    a search made visible. Only a handle that names nothing, or an object with one of our
    ``labels``, may be used. ``what`` names the dead object. CKR_OK for a handle that no object
    can have is a failure.
    """
    rv, label = label_of(raw, session, handle)
    if rv in NO_OBJECT or (rv == CKR_OK and label in labels):
        return True
    of_nobody = is_of_nobody(raw, session, handle, rv, label)
    if of_nobody and rv == CKR_OK:
        fail_as(
            "self_contradiction",
            kind="lifecycle",
            label=f"C_GetAttributeValue with the handle of {what}",
            operation="C_GetAttributeValue",
            inherit_mechanism=False,
            expected=NO_OBJECT,
            actual=rv,
            summary=f"C_GetAttributeValue returned CKR_OK and an empty label for the handle of "
            f"{what}, but a search finds no object without a label",
        )
    if not of_nobody and (rv == CKR_OK or hides_the_label(rv, label)):
        note_reused_number(f"an object that is not of this test has the number of {what}")
        return False
    classify_refusal(
        rv,
        HANDLE_ERRORS,
        label=f"C_GetAttributeValue with the handle of {what}",
        operation="C_GetAttributeValue",
    )
    note(
        f"C_GetAttributeValue returned {ckr_name(rv)} for the handle of {what}, which does not "
        "say whether another object has it now, so nothing else was called with it",
        ComplianceLevel.STANDARD,
        reference="PKCS#11 object handles",
    )
    return False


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
        return rv, output_bytes(
            f"C_{self.operation}{step}", out, size.value
        ) if gives and rv == CKR_OK else b""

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
        return output_bytes(function, room, size.value)

    def restore(self, state: bytes, key: int) -> int:
        keys = (0, key) if self.operation == "Sign" else (key, 0)
        restore = self.rs.raw.C_SetOperationState
        return int(restore(self.rs.sh, to_ubyte_buf(state), len(state), *keys))
