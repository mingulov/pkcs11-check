"""A new session starts with no operation: that of a closed session is over.

C_CloseSession "cancels all pending operations", and the standard gives no operation to a session
but by its C_*Init function. A module that keeps the state of a session in a place that the next
session gets as well mixes the data of two parts of an application.

The search has tests of its own, see `TestActiveSearchInvalidation` in `test_session_edge_cases.py`.
"""

from __future__ import annotations

import ctypes
import hashlib
from collections.abc import Callable, Iterator
from ctypes import byref
from types import SimpleNamespace
from typing import Any

import pytest

from pkcs11_check.classification import fail_as
from pkcs11_check.compliance import ComplianceLevel, note
from pkcs11_check.raw.bootstrap import close_session_quietly, login_user, open_session
from pkcs11_check.raw.pack import PackedMechanism, mech_simple
from pkcs11_check.raw.pack_mechanisms import mech_gcm_message
from pkcs11_check.raw.recipes import gen_ec_keypair, output_of, to_ubyte_buf
from pkcs11_check.raw.rv import ckr_name, expect_rv
from pkcs11_check.raw.types_std import (
    CK_ULONG,
    CKA_PRIVATE,
    CKF_MESSAGE_DECRYPT,
    CKF_MESSAGE_ENCRYPT,
    CKF_MESSAGE_SIGN,
    CKF_MESSAGE_VERIFY,
    CKM_AES_GCM,
    CKM_ECDSA,
    CKM_SHA224,
    CKM_SHA256,
    CKM_SHA256_HMAC,
    CKM_SHA384,
    CKM_SHA512,
    CKM_SHA_1,
    CKR_AEAD_DECRYPT_FAILED,
    CKR_ENCRYPTED_DATA_INVALID,
    CKR_KEY_HANDLE_INVALID,
    CKR_OBJECT_HANDLE_INVALID,
    CKR_OK,
    CKR_OPERATION_ACTIVE,
    CKR_OPERATION_NOT_INITIALIZED,
    CKR_SIGNATURE_INVALID,
    CKU_USER,
)
from pkcs11_check.testcases._further_session import READ_WRITE, open_alongside
from pkcs11_check.testcases._own_objects import (
    P256,
    SECRET,
    InParts,
    KeyWork,
    OwnObjects,
    cipher_work,
    mac_work,
)
from pkcs11_check.testcases._side_question import read_or_none
from pkcs11_check.testcases.conftest import (
    classify_negative_rv,
    classify_refusal,
    get_pin_bytes,
)

pytestmark = [pytest.mark.access]

_DATA = bytes(range(16))
_DIGESTS = {
    "SHA256": (CKM_SHA256, hashlib.sha256),
    "SHA224": (CKM_SHA224, hashlib.sha224),
    "SHA384": (CKM_SHA384, hashlib.sha384),
    "SHA512": (CKM_SHA512, hashlib.sha512),
    "SHA_1": (CKM_SHA_1, hashlib.sha1),
}
_NO_SUCH_KEY = (CKR_KEY_HANDLE_INVALID, CKR_OBJECT_HANDLE_INVALID)
#: Who says this has compared data, and only an active operation can do that.
_ABOUT_DATA = (CKR_SIGNATURE_INVALID, CKR_ENCRYPTED_DATA_INVALID, CKR_AEAD_DECRYPT_FAILED)
_OPERATIONS = ["Digest", "Sign", "Verify", "Encrypt", "Decrypt"]
_MESSAGES = {
    "MessageEncrypt": CKF_MESSAGE_ENCRYPT,
    "MessageDecrypt": CKF_MESSAGE_DECRYPT,
    "MessageSign": CKF_MESSAGE_SIGN,
    "MessageVerify": CKF_MESSAGE_VERIFY,
}


class _Operation:
    """One kind of operation: how it starts, and every call that needs it to be active."""

    def __init__(self, rs: Any, name: str) -> None:
        self.rs, self.raw, self.name = rs, rs.raw, name
        self.verb = name.removeprefix("Message")
        self.is_message = name != self.verb
        self.signature = bytes(32)
        self.key: int | None = None
        self.work: KeyWork | None = None
        self.in_parts = True
        self.mechanism: Callable[[], PackedMechanism]
        if self.is_message:
            self._for_messages()
        elif name == "Digest":
            self._for_a_digest()
        elif name in ("Encrypt", "Decrypt"):
            work = cipher_work(rs, name)
            self._with_a_secret_key(work)
        else:
            self._for_a_signature()

    # -- the key and the mechanism --------------------------------------------------------

    def _for_a_digest(self) -> None:
        name = next((each for each in _DIGESTS if self.rs.has_mechanism(each)), None)
        if name is None:
            pytest.skip("no digest mechanism for this test")
        number, self.expected_digest = _DIGESTS[name]
        self.mechanism = lambda: mech_simple(number)

    def _with_a_secret_key(self, work: KeyWork | None) -> None:
        if work is None:
            pytest.skip(f"no mechanism to {self.verb.lower()} with a secret key")
        self.mechanism, self.work = work.mechanism, work
        made = OwnObjects(self.rs, work=work).make((SECRET,))
        if not made:
            pytest.skip(f"the module makes no secret key to {self.verb.lower()} with")
        self.key = made[0].handle
        if self.verb == "Verify" and work.start(self.raw, self.rs.sh, self.key) == CKR_OK:
            self.signature = work.finish(self.raw, self.rs.sh)[1]

    def _for_a_signature(self) -> None:
        if (work := mac_work(self.rs)) is not None:
            self._with_a_secret_key(work)
        elif self.rs.has_mechanism("ECDSA"):
            public, private = gen_ec_keypair(self.raw, self.rs.sh, P256)
            self.key = public if self.name == "Verify" else private
            self.mechanism, self.in_parts = lambda: mech_simple(CKM_ECDSA), False
            self.signature = bytes(64)
        else:
            pytest.skip("neither CKM_SHA256_HMAC nor CKM_ECDSA is supported")

    def _for_messages(self) -> None:
        init, flag = f"C_{self.name}Init", int(_MESSAGES[self.name])
        if init not in self.raw.available_function_names():
            pytest.skip(f"{init} is not in the function list")
        if self.verb in ("Encrypt", "Decrypt"):
            if not self.rs.has_mechanism_flag("AES_GCM", flag):
                pytest.skip(f"CKM_AES_GCM does not offer C_{self.name}Init")
            packed = mech_gcm_message(CKM_AES_GCM, bytes(range(12)))
            self._with_a_secret_key(cipher_work(self.rs))
            self.mechanism = lambda: packed
        elif self.rs.has_mechanism_flag("SHA256_HMAC", flag):
            self._with_a_secret_key(mac_work(self.rs))
            self.mechanism = lambda: mech_simple(CKM_SHA256_HMAC)
        elif self.rs.has_mechanism_flag("ECDSA", flag):
            public, private = gen_ec_keypair(self.raw, self.rs.sh, P256)
            self.key = public if self.verb == "Verify" else private
            self.mechanism, self.signature = lambda: mech_simple(CKM_ECDSA), bytes(64)
        else:
            pytest.skip(f"neither CKM_SHA256_HMAC nor CKM_ECDSA offers {init}")

    # -- the calls --------------------------------------------------------------------------

    def start(self, session: int) -> None:
        """An operation with some data, or without if the module takes none in parts."""
        function = f"C_{self.name}Init"
        rv = self._init(session)
        if rv in _NO_SUCH_KEY and session != self.rs.sh and self.work is not None:
            # Whether sessions share their objects is the question of other tests.
            note(
                f"{function} does not find a session key that another session made "
                f"({ckr_name(rv)}): this test makes one in each session",
                ComplianceLevel.STANDARD,
                reference="PKCS#11 session objects",
            )
            there = SimpleNamespace(
                raw=self.raw,
                sh=session,
                has_mechanism=self.rs.has_mechanism,
                has_mechanism_flag=self.rs.has_mechanism_flag,
            )
            if made := OwnObjects(there, work=self.work).make((SECRET,)):
                self.key = made[0].handle
                rv = self._init(session)
        expect_rv(rv, CKR_OK, operation=function)
        steps = {name: call for name, call in self._steps(session)}
        if self.is_message:
            steps[f"C_{self.verb}Message"]()  # one message; its answer is no question here
        elif self.in_parts and (rv := steps[f"C_{self.name}Update"]()[0]) != CKR_OK:
            classify_refusal(rv, label="data in parts", operation=f"C_{self.name}Update")
            self.in_parts = False
            rv = self._init(session)  # the refusal may have ended the operation
            expect_rv(rv, CKR_OK, CKR_OPERATION_ACTIVE, operation=function)

    def _init(self, session: int) -> int:
        key = () if self.key is None else (self.key,)
        init = getattr(self.raw, f"C_{self.name}Init")
        return int(init(session, self.mechanism().byref(), *key))

    def _steps(self, session: int) -> Iterator[tuple[str, Callable[[], tuple[int, bytes]]]]:
        """Every call without its C_*Init. C_*Final comes first: it needs no more data."""
        verb = self.verb
        data = to_ubyte_buf(_DATA), len(_DATA)
        signature = to_ubyte_buf(self.signature), len(self.signature)

        def call(name: str, *args: Any, gives: bool = False) -> tuple[int, bytes]:
            out, size = (ctypes.c_ubyte * 256)(), CK_ULONG(256)
            room = (out, byref(size)) if gives else ()
            rv = int(getattr(self.raw, name)(session, *args, *room))
            return rv, output_of(name, rv, out, size.value) if gives else b""

        gives = verb != "Verify"
        if self.is_message:
            mechanism = self.mechanism()
            pointer, length = mechanism.ck.pParameter, mechanism.ck.ulParameterLen
            parameter = pointer if length else None, length
            aad = (None, 0) if verb in ("Encrypt", "Decrypt") else ()
            args = parameter + aad + data + (() if gives else signature)
            whole, begin = f"C_{verb}Message", f"C_{verb}MessageBegin"
            yield whole, lambda: call(whole, *args, gives=gives)
            yield begin, lambda: call(begin, *parameter, *aad)
            yield f"C_{self.name}Final", lambda: call(f"C_{self.name}Final")
            return
        last = () if gives else signature
        update = verb in ("Encrypt", "Decrypt")
        yield f"C_{verb}Final", lambda: call(f"C_{verb}Final", *last, gives=gives)
        yield f"C_{verb}Update", lambda: call(f"C_{verb}Update", *data, gives=update)
        yield f"C_{verb}", lambda: call(f"C_{verb}", *data, *last, gives=gives)

    def is_not_active(self, session: int, ended: str, *, backwards: bool = False) -> None:
        """Judge every call in a session that started nothing.

        A refused call may end what was left over, so two sessions get another order. Not to
        verify: more data makes the signature wrong, and that would hide what goes on.
        """
        steps = list(self._steps(session))
        for function, call in reversed(steps) if backwards and self.verb != "Verify" else steps:
            if function not in self.raw.available_function_names():
                continue
            rv, result = call()
            what = f"{function} without C_{self.name}Init in a session opened after {ended}"
            if rv == CKR_OK:
                fail_as(
                    "self_contradiction",
                    kind="lifecycle",
                    label=f"operation of a closed session: {self.name}",
                    operation=function,
                    inherit_mechanism=False,
                    expected=CKR_OPERATION_NOT_INITIALIZED,
                    actual=rv,
                    summary=f"{what} returned CKR_OK{self._shown(result)}",
                )
            if rv in _ABOUT_DATA:
                classify_negative_rv(
                    rv, (CKR_OPERATION_NOT_INITIALIZED,), label=what, operation=function
                )
            # Which code a session without an operation gets is the question of other tests.
            classify_refusal(rv, (CKR_OPERATION_NOT_INITIALIZED,), label=what, operation=function)

    def _shown(self, result: bytes) -> str:
        if self.name == "Digest" and result == self.expected_digest(_DATA).digest():
            return ": the digest of the data of the closed session"
        return f" and {len(result)} bytes" if result else ""


@pytest.fixture
def rs(p11_raw_session: Any) -> Iterator[Any]:
    """The session of the test. One that the test opened in its place is closed here."""
    own = p11_raw_session.sh
    yield p11_raw_session
    if p11_raw_session.sh != own:
        close_session_quietly(p11_raw_session.raw, p11_raw_session.sh)


class TestOperationOfAClosedSession:
    """An operation is started and gets data. Then its session is closed and a new one opened."""

    @pytest.mark.parametrize("name", [*_OPERATIONS, *_MESSAGES])
    def test_c_close_session(self, rs: Any, name: str) -> None:
        """Two sessions at once: a module may not use the place of the last one again at first."""
        operation = _Operation(rs, name)
        opened = [open_alongside(rs, read_only_ok=True)]
        try:
            try:
                opened.append(open_alongside(rs, read_only_ok=True))
            except pytest.skip.Exception:  # one is enough where the token gives no more
                pass
            for session in opened:
                operation.start(session)
            count = len(opened)
            while opened:
                expect_rv(rs.raw.C_CloseSession(opened[-1]), CKR_OK, operation="C_CloseSession")
                opened.pop()
            for _ in range(count):
                opened.append(open_alongside(rs, read_only_ok=True))
            for place, session in enumerate(opened):
                operation.is_not_active(session, "C_CloseSession", backwards=place == 1)
        finally:
            for session in opened:
                close_session_quietly(rs.raw, session)

    @pytest.mark.parametrize("name", [*_OPERATIONS, *_MESSAGES])
    def test_c_close_all_sessions(self, rs: Any, p11_config: Any, name: str) -> None:
        """The login ends too, so the new session gets one: an operation may need it."""
        operation = _Operation(rs, name)
        operation.start(rs.sh)
        function, pin = "C_CloseAllSessions", get_pin_bytes(p11_config)
        expect_rv(rs.raw.C_CloseAllSessions(rs.slot_id), CKR_OK, operation=function)
        rs.sh = open_session(rs.raw, rs.slot_id, READ_WRITE)
        if pin is not None:
            login_user(rs.raw, rs.sh, CKU_USER, pin)
        operation.is_not_active(rs.sh, function, backwards=True)


class TestOperationAfterLogout:
    """The session stays open, and "it may or may not be the case that" its operations do."""

    @pytest.mark.parametrize("name", ["Sign", "Encrypt", "Decrypt"])
    def test_a_result_after_logout_is_the_right_one(
        self, rs: Any, p11_config: Any, name: str
    ) -> None:
        """An operation with a private key that goes on after C_Logout still uses this key."""
        if (pin := get_pin_bytes(p11_config)) is None:
            pytest.skip("C_Logout needs a login, and no PIN is set")
        work = mac_work(rs) if name == "Sign" else cipher_work(rs, name)
        if work is None:
            pytest.skip(f"no mechanism to {name.lower()} with a secret key")
        made = OwnObjects(rs, private=True, work=work).make((SECRET,))
        if not made or read_or_none(rs.raw, rs.sh, made[0].handle, CKA_PRIVATE) in (None, b"\0"):
            pytest.skip("the module makes no private secret key for this test")
        key, parts = made[0].handle, InParts(rs, name)
        if not (expected := parts.whole(work, key)):
            pytest.skip(f"C_{name}Init and its parts do not work with this key")
        expect_rv(work.start(rs.raw, rs.sh, key), CKR_OK)
        first = parts.update()
        expect_rv(rs.raw.C_Logout(rs.sh), CKR_OK, operation="C_Logout")
        try:
            rest = parts.rest()
        finally:
            login_user(rs.raw, rs.sh, CKU_USER, pin)
        if rest and first + rest != expected:
            fail_as(
                "wrong_result",
                kind="crypto",
                label=f"operation after C_Logout: {name}",
                operation=f"C_{name}Final",
                inherit_mechanism=False,
                summary=f"C_{name}Final returned CKR_OK after C_Logout, with another result than "
                "the same operation without a logout",
            )
