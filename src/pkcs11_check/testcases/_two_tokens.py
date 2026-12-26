"""Two tokens of one module at the same time, for `test_two_slots`.

Every call is made as it is, without the usual recipes: these end a stale operation and try
again, look for another object, or compare an answer with what the module did before, and all
of that is about one token. The caller judges each answer by itself.
"""

from __future__ import annotations

import ctypes
import hashlib
import os
import secrets
from collections.abc import Generator, Iterator, Sequence
from contextlib import contextmanager, suppress
from ctypes import byref
from dataclasses import dataclass, field
from types import SimpleNamespace
from typing import Any, NoReturn

import pytest

from pkcs11_check.classification import fail_as, record_as, xfail_as
from pkcs11_check.core.second_token import second_slot_id
from pkcs11_check.raw.pack import (
    PackedAttribute,
    PackedMechanism,
    attr_bool,
    attr_bytes,
    attr_ulong,
    mech_bytes,
    mech_simple,
    template,
)
from pkcs11_check.raw.recipes import (
    get_mechanism_list,
    output_bytes,
    request_session_reopen,
    to_ubyte_buf,
)
from pkcs11_check.raw.rv import ckr_name
from pkcs11_check.raw.types_std import (
    CK_ATTRIBUTE,
    CK_NOTIFY,
    CK_OBJECT_HANDLE,
    CK_SESSION_HANDLE,
    CK_SESSION_INFO,
    CK_TOKEN_INFO,
    CK_ULONG,
    CKA_CLASS,
    CKA_DECRYPT,
    CKA_DERIVE,
    CKA_ENCRYPT,
    CKA_KEY_TYPE,
    CKA_LABEL,
    CKA_PRIVATE,
    CKA_SIGN,
    CKA_TOKEN,
    CKA_VALUE,
    CKA_VALUE_LEN,
    CKA_VERIFY,
    CKF_LOGIN_REQUIRED,
    CKF_RW_SESSION,
    CKF_WRITE_PROTECTED,
    CKK_AES,
    CKK_GENERIC_SECRET,
    CKM_AES_CBC,
    CKM_AES_CMAC,
    CKM_AES_ECB,
    CKM_AES_KEY_GEN,
    CKM_GENERIC_SECRET_KEY_GEN,
    CKM_SHA256,
    CKM_SHA256_HMAC,
    CKM_SHA384,
    CKM_SHA512,
    CKM_SHA_1,
    CKO_DATA,
    CKO_SECRET_KEY,
    CKR_CRYPTOKI_NOT_INITIALIZED,
    CKR_DEVICE_MEMORY,
    CKR_FUNCTION_NOT_SUPPORTED,
    CKR_HOST_MEMORY,
    CKR_OK,
    CKR_PIN_INCORRECT,
    CKR_PIN_LOCKED,
    CKR_SESSION_CLOSED,
    CKR_SESSION_COUNT,
    CKR_SESSION_HANDLE_INVALID,
    CKR_SESSION_READ_ONLY,
    CKR_TOKEN_RESOURCE_EXCEEDED,
    CKR_TOKEN_WRITE_PROTECTED,
    CKR_USER_ALREADY_LOGGED_IN,
    CKR_USER_NOT_LOGGED_IN,
    CKS_RO_PUBLIC_SESSION,
    CKS_RO_USER_FUNCTIONS,
    CKS_RW_USER_FUNCTIONS,
    CKU_USER,
)
from pkcs11_check.testcases._further_session import (
    NO_FURTHER_SESSION,
    READ_ONLY,
    READ_WRITE,
    check_session_count_refusal,
)
from pkcs11_check.testcases._object_labels import new_object_label
from pkcs11_check.testcases._own_objects import NO_OBJECT, hides_the_label

TESTED, SECOND = "the tested token", "the second token"
_USER_STATES = (int(CKS_RO_USER_FUNCTIONS), int(CKS_RW_USER_FUNCTIONS))
#: Two tokens may need more memory or sessions than one of them.
LIMITS = frozenset(
    int(rv)
    for rv in (CKR_DEVICE_MEMORY, CKR_HOST_MEMORY, CKR_SESSION_COUNT, CKR_TOKEN_RESOURCE_EXCEEDED)
)
_NO_SESSION = (CKR_CRYPTOKI_NOT_INITIALIZED, CKR_SESSION_CLOSED, CKR_SESSION_HANDLE_INVALID)
_DIGESTS = {
    CKM_SHA256: hashlib.sha256,
    CKM_SHA384: hashlib.sha384,
    CKM_SHA512: hashlib.sha512,
    CKM_SHA_1: hashlib.sha1,
}


class RefusedError(Exception):
    """A call returned something else than CKR_OK."""

    def __init__(self, side: Side, function: str, rv: int) -> None:
        super().__init__(f"{function} in a session of {side.name} returned {ckr_name(rv)}")
        self.side, self.function, self.rv = side, function, rv


@dataclass
class Side:
    """One of the two tokens and the session on it."""

    raw: Any
    slot_id: int
    sh: int
    name: str
    pin: bytes | None = field(default=None, repr=False)
    mechanisms: frozenset[int] = frozenset()
    #: A session of a token without this may be in the user state at any time.
    login_required: bool = True
    writable: bool = True
    #: The session objects that a test made and has not destroyed: handle -> label.
    made: dict[int, bytes] = field(default_factory=dict)
    #: The handles of dead objects. Another object, also one of the user, may have the number.
    ended: set[int] = field(default_factory=set)

    def ask(self, function: str, *args: Any) -> int:
        """The answer to a call. A function that the module does not have is not supported."""
        try:
            call = getattr(self.raw, function)
            return int(call(*args))
        except AttributeError:
            return int(CKR_FUNCTION_NOT_SUPPORTED)

    def need(self, function: str, *args: Any) -> None:
        if (rv := self.ask(function, *args)) != CKR_OK:
            raise RefusedError(self, function, rv)

    # -- session and login ---------------------------------------------------------

    def open(self, *kinds: int) -> int:
        """Open the session as the first of ``kinds`` that the token has left, or the answer."""
        made, rv = CK_SESSION_HANDLE(0), 0
        for flags in kinds:
            rv = self.ask("C_OpenSession", self.slot_id, flags, None, CK_NOTIFY(), byref(made))
            if rv == CKR_OK:
                self.sh, self.writable = int(made.value), bool(flags & CKF_RW_SESSION)
                self.made.clear()  # they ended with the session before
                self.ended.clear()
            if rv not in (CKR_SESSION_COUNT, CKR_TOKEN_WRITE_PROTECTED):
                break
        return rv

    def info(self) -> tuple[int, int, int]:
        """(return value, slot ID, state) of the session."""
        info = CK_SESSION_INFO()
        rv = self.ask("C_GetSessionInfo", self.sh, byref(info))
        return rv, int(info.slotID), int(info.state)

    def is_logged_in(self) -> bool:
        """Asked about a session that is open, whatever happened on the other token."""
        rv, _, state = self.info()
        if rv in _NO_SESSION:
            fail_mixed(
                f"the open session on {self.name} is lost after calls for the other token: "
                f"C_GetSessionInfo returned {ckr_name(rv)}",
                "C_GetSessionInfo",
                kind="lifecycle",
                rv=rv,
            )
        with preparing("tell the state of its session"):
            if rv != CKR_OK:
                raise RefusedError(self, "C_GetSessionInfo", rv)
        return state in _USER_STATES

    def log_in(self) -> None:
        assert self.pin is not None
        pin = to_ubyte_buf(self.pin)
        rv = self.ask("C_Login", self.sh, CKU_USER, pin, len(self.pin))
        if rv not in (CKR_OK, CKR_USER_ALREADY_LOGGED_IN):
            raise RefusedError(self, "C_Login", rv)

    def log_out(self) -> None:
        rv = self.ask("C_Logout", self.sh)
        self.made.clear()  # the private ones ended, and a login may give their numbers away
        if rv not in (CKR_OK, CKR_USER_NOT_LOGGED_IN):
            raise RefusedError(self, "C_Logout", rv)

    # -- objects -------------------------------------------------------------------

    def _make(self, function: str, attributes: Sequence[PackedAttribute], *mechanism: Any) -> int:
        given = {int(each.attribute.type): each.storage for each in attributes}
        if int(CKA_LABEL) not in given:  # `tidy` has to know it again
            named = attr_bytes(CKA_LABEL, new_label())
            attributes = [*attributes, named]
            given[int(CKA_LABEL)] = named.storage
        wanted, made = template(*attributes), CK_OBJECT_HANDLE(0)
        self.need(function, self.sh, *mechanism, wanted.ptr, wanted.count, byref(made))
        self.ended.discard(int(made.value))
        if int(CKA_TOKEN) in given and given[int(CKA_TOKEN)].value == 0:
            self.made[int(made.value)] = bytes(given[int(CKA_LABEL)])
        return int(made.value)

    def object_named(self, label: bytes, *, token: bool = False, private: bool = False) -> int:
        """An object with this label. A module without data objects makes a key instead."""
        common = [
            attr_bool(CKA_TOKEN, token),
            attr_bool(CKA_PRIVATE, private),
            attr_bytes(CKA_LABEL, label),
        ]
        data = [attr_ulong(CKA_CLASS, CKO_DATA), *common, attr_bytes(CKA_VALUE, label)]
        try:
            return self._make("C_CreateObject", data)
        except RefusedError as refused:
            if refused.rv in (CKR_USER_NOT_LOGGED_IN, CKR_SESSION_READ_ONLY):
                raise
            try:
                return self.aes_key(*common)
            except RefusedError:
                raise refused from None

    def _secret_key(self, kind: int, generate: int, *attributes: PackedAttribute) -> int:
        """A new 256-bit key: generated, or imported if the token cannot do the first."""
        if generate in self.mechanisms:
            wanted = [attr_ulong(CKA_VALUE_LEN, 32), *attributes]
            try:
                return self._make("C_GenerateKey", wanted, mech_simple(generate).byref())
            except RefusedError as error:
                refused = error
        else:
            refused = RefusedError(self, "C_GenerateKey", int(CKR_FUNCTION_NOT_SUPPORTED))
        value = attr_bytes(CKA_VALUE, secrets.token_bytes(32))
        common = [attr_ulong(CKA_CLASS, CKO_SECRET_KEY), attr_ulong(CKA_KEY_TYPE, kind)]
        try:
            return self._make("C_CreateObject", [*common, value, *attributes])
        except RefusedError as error:
            unknown = refused.rv == CKR_FUNCTION_NOT_SUPPORTED
            raise (error if unknown else refused) from None

    def aes_key(self, *attributes: PackedAttribute) -> int:
        if all(int(each.attribute.type) != CKA_TOKEN for each in attributes):
            attributes = (attr_bool(CKA_TOKEN, False), *attributes)
        return self._secret_key(int(CKK_AES), int(CKM_AES_KEY_GEN), *attributes)

    def cipher_key(self, *attributes: PackedAttribute) -> int:
        return self.aes_key(attr_bool(CKA_ENCRYPT, True), attr_bool(CKA_DECRYPT, True), *attributes)

    def mac_key(self, mechanism: int, *attributes: PackedAttribute) -> int:
        use = attr_bool(CKA_SIGN, True), attr_bool(CKA_VERIFY, True), *attributes
        if mechanism == CKM_AES_CMAC:
            return self.aes_key(*use)
        session = attr_bool(CKA_TOKEN, False)
        generate = int(CKM_GENERIC_SECRET_KEY_GEN)
        return self._secret_key(int(CKK_GENERIC_SECRET), generate, session, *use)

    def label_of(self, handle: int) -> tuple[int, bytes]:
        """(return value, label) of the object that this session has under ``handle``."""
        room = (ctypes.c_ubyte * 128)()
        wanted = (CK_ATTRIBUTE * 1)()
        wanted[0].type, wanted[0].ulValueLen = CKA_LABEL, len(room)
        wanted[0].pValue = ctypes.addressof(room)
        rv = self.ask("C_GetAttributeValue", self.sh, handle, wanted, 1)
        size = int(wanted[0].ulValueLen)
        return rv, bytes(room[:size]) if rv == CKR_OK and size <= len(room) else b""

    def _read_into(self, room: Any, attribute: int, handle: int) -> int:
        wanted = (CK_ATTRIBUTE * 1)()
        wanted[0].type, wanted[0].ulValueLen = attribute, ctypes.sizeof(room)
        wanted[0].pValue = ctypes.addressof(room)
        return self.ask("C_GetAttributeValue", self.sh, handle, wanted, 1)

    def names_an_object(self, handle: int) -> bool:
        """Whether ``handle`` is one of an object of this token itself."""
        return self._read_into(CK_ULONG(0), int(CKA_CLASS), handle) == CKR_OK

    def follows(self, owner: Side, handle: int) -> bool:
        """Whether this session sees a change that ``owner`` makes to its own key.

        It shows without a label that the handle names that key here too. Nothing is changed
        in this session, and the key is as before.
        """

        def read(side: Side) -> bool | None:
            value = ctypes.c_ubyte(0)
            rv = side._read_into(value, int(CKA_DERIVE), handle)
            return bool(value.value) if rv == CKR_OK else None

        def write(value: bool) -> bool:
            wanted = template(attr_bool(CKA_DERIVE, value))
            given = wanted.ptr, wanted.count
            return owner.ask("C_SetAttributeValue", owner.sh, handle, *given) == CKR_OK

        if (first := read(owner)) is None or read(self) != first or not write(not first):
            return False
        followed = read(self) == (not first)
        return write(first) and followed and read(self) == first

    def find(self, label: bytes) -> list[int]:
        return list(run_alone(search_steps(self, label)))

    def destroy(self, *handles: int) -> None:
        """Destroy objects that a test made. An object is destroyed once."""
        for handle in handles:
            if handle in self.ended:
                continue
            if self.ask("C_DestroyObject", self.sh, handle) == CKR_OK:
                self.ended.add(handle)
            self.made.pop(handle, None)

    def tidy(self) -> None:
        """Destroy the session objects that the test left.

        A module may have ended them by itself, and an object of the user may have the number
        now. So each one has to show its label, or a search has to find it by the label.
        """
        for handle, label in tuple(self.made.items()):
            rv, found = self.label_of(handle)
            if rv == CKR_OK and found == label:
                self.destroy(handle)
            elif rv not in NO_OBJECT and hides_the_label(rv, found):
                with suppress(RefusedError):
                    self.destroy_named(label)
        self.made.clear()

    def destroy_named(self, label: bytes) -> None:
        """Destroy what a search finds, unless it is an object with another label.

        The user may have objects too, and a module may ignore the template of a search.
        """
        found = self.find(label)
        told = {handle: self.label_of(handle) for handle in found}
        hidden = [handle for handle in found if hides_the_label(*told[handle])]
        # A module may ignore the template, or give each object in one search only.
        if hidden and (self.find(new_label()) or len(self.find(label)) != len(found)):
            hidden = []
        self.destroy(*(h for h in found if told[h] == (CKR_OK, label) or h in hidden))

    # -- operations ----------------------------------------------------------------

    def once(self, operation: str, mechanism: PackedMechanism, key: int, data: bytes) -> bytes:
        """``C_<operation>Init`` and ``C_<operation>`` with all the data."""
        self.need(f"C_{operation}Init", self.sh, mechanism.byref(), key)
        out, size = (ctypes.c_ubyte * 1024)(), CK_ULONG(1024)
        self.need(f"C_{operation}", self.sh, to_ubyte_buf(data), len(data), out, byref(size))
        return output_bytes(f"C_{operation}", out, size.value)


@dataclass
class TwoTokens:
    tested: Side
    second: Side
    #: C_Login to the second token, if it is refused only while the user is logged in to the
    #: tested one.
    refused_beside: RefusedError | None = None

    def both(self) -> tuple[Side, Side]:
        return self.tested, self.second

    def start_over(self) -> None:
        """New sessions for the next test: an operation that nobody can end may be active."""
        self.second.ask("C_CloseSession", self.second.sh)
        self.second.sh = 0
        request_session_reopen()

    def common_mechanism(self, wanted: Sequence[int], what: str) -> int:
        """The first of ``wanted`` that both tokens have, or skip."""
        for mechanism in wanted:
            if all(int(mechanism) in side.mechanisms for side in self.both()):
                return int(mechanism)
        pytest.skip(f"the two tokens have no common mechanism to {what}")

    def cipher(self) -> PackedMechanism:
        found = self.common_mechanism((CKM_AES_ECB, CKM_AES_CBC), "encrypt with AES")
        return mech_simple(found) if found == CKM_AES_ECB else mech_bytes(found, bytes(16))

    def mac(self) -> int:
        return self.common_mechanism((CKM_SHA256_HMAC, CKM_AES_CMAC), "make a MAC")

    def digest(self) -> tuple[int, Any]:
        found = self.common_mechanism(tuple(_DIGESTS), "make a digest")
        return found, next(make for name, make in _DIGESTS.items() if name == found)


def new_label() -> bytes:
    """A label that nobody else uses: an object with it is the one that was made with it."""
    return new_object_label().encode()


# -- operations in steps: each generator makes one call and then gives way -----------------

Steps = Generator[None, None, Any]


def _halves(data: bytes) -> tuple[bytes, bytes]:
    middle = 16 * (len(data) // 32)
    return data[:middle], data[middle:]


def digest_steps(side: Side, mechanism: int, data: bytes) -> Steps:
    side.need("C_DigestInit", side.sh, mech_simple(mechanism).byref())
    yield
    for part in _halves(data):
        side.need("C_DigestUpdate", side.sh, to_ubyte_buf(part), len(part))
        yield
    out, size = (ctypes.c_ubyte * 128)(), CK_ULONG(128)
    side.need("C_DigestFinal", side.sh, out, byref(size))
    return output_bytes("C_DigestFinal", out, size.value)


def encrypt_steps(side: Side, mechanism: PackedMechanism, key: int, data: bytes) -> Steps:
    side.need("C_EncryptInit", side.sh, mechanism.byref(), key)
    yield
    result, out = b"", (ctypes.c_ubyte * 1024)()
    for part in _halves(data):
        size = CK_ULONG(1024)
        side.need("C_EncryptUpdate", side.sh, to_ubyte_buf(part), len(part), out, byref(size))
        result += output_bytes("C_EncryptUpdate", out, size.value)
        yield
    size = CK_ULONG(1024)
    side.need("C_EncryptFinal", side.sh, out, byref(size))
    return result + output_bytes("C_EncryptFinal", out, size.value)


def mac_steps(side: Side, mechanism: int, key: int, data: bytes) -> Steps:
    side.need("C_SignInit", side.sh, mech_simple(mechanism).byref(), key)
    yield
    for part in _halves(data):
        side.need("C_SignUpdate", side.sh, to_ubyte_buf(part), len(part))
        yield
    out, size = (ctypes.c_ubyte * 128)(), CK_ULONG(128)
    side.need("C_SignFinal", side.sh, out, byref(size))
    return output_bytes("C_SignFinal", out, size.value)


def search_steps(side: Side, label: bytes) -> Steps:
    """The handles of the objects with this label, asked for one by one."""
    wanted = template(attr_bytes(CKA_LABEL, label))
    side.need("C_FindObjectsInit", side.sh, wanted.ptr, wanted.count)
    found: list[int] = []
    try:
        while len(found) < 8:
            yield
            one, count = CK_OBJECT_HANDLE(0), CK_ULONG(0)
            side.need("C_FindObjects", side.sh, byref(one), 1, byref(count))
            if count.value == 0:
                break
            found.append(int(one.value))
    except RefusedError:
        side.ask("C_FindObjectsFinal", side.sh)
        raise
    side.need("C_FindObjectsFinal", side.sh)
    return found


def run_alone(steps: Steps) -> Any:
    while True:
        try:
            next(steps)
        except StopIteration as end:
            return end.value


def run_in_turns(*several: Steps) -> list[Any]:
    """Make one call of each in turn until all are done; their results in the same order."""
    results: list[Any] = [None] * len(several)
    running = dict(enumerate(several))
    while running:
        for place, steps in tuple(running.items()):
            try:
                next(steps)
            except StopIteration as end:
                results[place] = end.value
                del running[place]
    return results


# -- verdicts ------------------------------------------------------------------------------


def fail_mixed(
    summary: str, operation: str, *, reason: str = "self_contradiction", kind: str, rv: Any = None
) -> NoReturn:
    """The module does not keep the two tokens apart."""
    fail_as(
        reason,
        kind=kind,
        label="two tokens at once",
        operation=operation,
        mechanism=None,
        inherit_mechanism=False,
        actual=rv,
        summary=summary,
    )


@contextmanager
def preparing(
    what: str, *, may_refuse: tuple[int, ...] = (), stores: bool = False
) -> Iterator[None]:
    """What one token refuses here, by itself, says nothing about two of them.

    ``may_refuse``: with these answers the token does not allow what was asked for.
    ``stores``: a token object was asked for, which a write-protected token does not take.
    """
    try:
        yield
    except RefusedError as refused:
        side, rv = refused.side, refused.rv
        if rv == CKR_FUNCTION_NOT_SUPPORTED or rv in may_refuse:
            pytest.skip(f"{side.name} cannot {what}: {refused}")
        if rv == CKR_USER_NOT_LOGGED_IN and side.pin is None:
            variable = "P11TEST_PIN" if side.name == TESTED else "P11TEST_OTHER_PIN"
            pytest.skip(f"{side.name} wants a login to {what}; {variable} is not set")
        if rv in (CKR_SESSION_READ_ONLY, CKR_TOKEN_WRITE_PROTECTED) and side.info()[2] in (
            CKS_RO_PUBLIC_SESSION,
            CKS_RO_USER_FUNCTIONS,
        ):
            pytest.skip(f"{side.name} gives only read-only sessions: it cannot {what}")
        if stores and not side.writable:
            pytest.skip(f"{side.name} is write-protected: it cannot {what}")
        xfail_as(
            "not_operational",
            label="two tokens at once",
            operation=refused.function,
            mechanism=None,
            inherit_mechanism=False,
            expected=CKR_OK,
            actual=rv,
            summary=f"{side.name} cannot {what}: {refused}",
        )


def judge_refusal_in_turns(refused: RefusedError, what: str) -> NoReturn:
    """A call that worked when only this token was in use."""
    text = f"{refused}, but only while {what}; the same calls worked with this token alone"
    if refused.rv in LIMITS:
        xfail_as(
            "honest_deviation",
            label="two tokens at once",
            operation=refused.function,
            mechanism=None,
            inherit_mechanism=False,
            actual=refused.rv,
            summary=text,
        )
    fail_mixed(text, refused.function, kind="lifecycle", rv=refused.rv)


# -- the session on the second token --------------------------------------------------------


class SecondSession:
    """The session on the second token: opened once for a test file, and again if it is lost."""

    def __init__(self, raw: Any, config: Any, tested_slot: int) -> None:
        self._raw = raw
        self._pin = config.other_pin.get_secret_value().encode() if config.other_pin else None
        self._refused: str | None = None
        self._refused_beside: RefusedError | None = None
        slot_id = second_slot_id(raw, config.other_slot, tested_slot, os.environ)
        self._tested_flags = self._token_flags(tested_slot)
        flags = self._token_flags(slot_id)
        self._writable = not flags & CKF_WRITE_PROTECTED
        self.side = Side(
            raw,
            slot_id,
            0,
            SECOND,
            pin=self._pin,
            mechanisms=frozenset(int(each) for each in get_mechanism_list(raw, slot_id)),
            login_required=bool(flags & CKF_LOGIN_REQUIRED),
        )

    def _token_flags(self, slot_id: int) -> int:
        info = CK_TOKEN_INFO()
        known = int(self._raw.C_GetTokenInfo(slot_id, byref(info))) == CKR_OK
        return int(info.flags) if known else int(CKF_LOGIN_REQUIRED)

    def beside(self, rs: Any, config: Any) -> TwoTokens:
        """Both tokens, each with its session, for one test."""
        pin = config.pin.get_secret_value().encode() if config.pin else None
        names = rs.mechanisms  # also reads the numbers
        tested = Side(
            rs.raw,
            rs.slot_id,
            rs.sh,
            TESTED,
            pin=pin or None,
            mechanisms=frozenset(rs._mechanism_ids or ()) if names else frozenset(),
            login_required=bool(self._tested_flags & CKF_LOGIN_REQUIRED),
            writable=not self._tested_flags & CKF_WRITE_PROTECTED,
        )
        return TwoTokens(tested, self.ready(tested), self._refused_beside)

    def ready(self, tested: Side) -> Side:
        """The open session, with the user logged in if the PIN is given."""
        side = self.side
        if self._refused is not None:  # a wrong PIN is sent once
            raise RuntimeError(self._refused)
        if not side.sh or side.info()[0] != CKR_OK:
            kinds = (READ_WRITE, READ_ONLY) if self._writable else (READ_ONLY,)
            if (rv := side.open(*kinds)) == CKR_SESSION_COUNT:
                check_session_count_refusal(self._raw, side.slot_id, flags=READ_ONLY, held=0)
                pytest.skip(f"no session on the second token: {NO_FURTHER_SESSION}")
            if rv != CKR_OK:
                with preparing("be used together with the tested one"):
                    raise RefusedError(side, "C_OpenSession", rv)
        if side.pin is None or self._refused_beside is not None or side.is_logged_in():
            return side
        try:
            self._log_in()
        except RefusedError as refused:
            if refused.rv not in LIMITS:
                # At once: a login to this token alone may be what makes it work.
                if self._logs_in_now():
                    record_as(
                        "not_operational",
                        label="two tokens at once",
                        operation=refused.function,
                        inherit_mechanism=False,
                        expected=CKR_OK,
                        actual=refused.rv,
                        summary=f"{refused}, and the same login worked when repeated at once",
                    )
                    return side
                if self._logs_in_without(tested):
                    self._refused_beside = refused
                    return side
            with preparing("log in"):
                raise
        return side

    def _logs_in_now(self) -> bool:
        """Whether the same login works now, with nothing changed: one refusal may pass."""
        try:
            self._log_in()
        except RefusedError:  # audit-ok: the first refusal is the one that is judged
            return False
        return True

    def _log_in(self) -> None:
        try:
            self.side.log_in()
        except RefusedError as refused:
            if refused.rv in (CKR_PIN_INCORRECT, CKR_PIN_LOCKED):
                self._refused = f"the second token refuses P11TEST_OTHER_PIN: {refused}"
                raise RuntimeError(self._refused) from None
            raise

    def _logs_in_without(self, tested: Side) -> bool:
        """Whether the same login works as soon as nobody is logged in to the tested token."""
        if tested.pin is None or tested.sh == self.side.sh or not tested.is_logged_in():
            return False
        try:
            tested.log_out()
            self._log_in()
            works = True
        except RefusedError:
            works = False
        with suppress(RefusedError):
            if works:
                self.side.log_out()
            tested.log_in()
        return works

    def close(self) -> None:
        if self.side.sh:
            self.side.ask("C_CloseSession", self.side.sh)

    def as_only_token(self, config: Any) -> tuple[Any, Any]:
        """(session, settings) for the helpers that work on one token, about this one."""
        side = self.side
        settings = SimpleNamespace(
            pin=config.other_pin,
            so_pin=config.other_so_pin,
            slot=f"--other-slot (slot ID {side.slot_id})",
        )
        return SimpleNamespace(raw=side.raw, slot_id=side.slot_id, sh=side.sh), settings


__all__ = [
    "LIMITS",
    "SECOND",
    "TESTED",
    "RefusedError",
    "SecondSession",
    "Side",
    "TwoTokens",
    "digest_steps",
    "encrypt_steps",
    "fail_mixed",
    "judge_refusal_in_turns",
    "mac_steps",
    "new_label",
    "preparing",
    "run_alone",
    "run_in_turns",
    "search_steps",
]
