"""Asynchronous sessions (PKCS#11 v3.2) with C_AsyncComplete, C_AsyncGetID and C_AsyncJoin.

A client of such a session relies on three things: it gets the same results as in an ordinary
session, it can tell from CKR_PENDING and CK_ASYNC_DATA when and where they are, and the module
no longer writes into its memory once an operation is over.

No test demands CKR_PENDING. A module may do some or all of its work at once, see
`_async_operation`. Then the results are judged all the same.
"""

from __future__ import annotations

import hashlib
import uuid
from collections.abc import Callable, Iterator
from ctypes import byref
from dataclasses import dataclass
from functools import partial
from typing import Any, NamedTuple, NoReturn, Protocol

import pytest
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

from pkcs11_check.classification import (
    fail_as,
    raise_for_record,
    record,
    record_as,
    xfail_as,
)
from pkcs11_check.compliance import ComplianceLevel, note
from pkcs11_check.raw import key_login
from pkcs11_check.raw.api import ckm_name
from pkcs11_check.raw.bootstrap import close_session_quietly, open_session
from pkcs11_check.raw.ec import encode_named_curve_parameters
from pkcs11_check.raw.pack import PackedMechanism, mech_simple, template
from pkcs11_check.raw.recipes import (
    destroy_quietly,
    get_session_info,
    pack_attrs,
    to_ubyte_buf,
    told_attribute,
)
from pkcs11_check.raw.rv import CkrAssertionError, ckr_name, expect_rv
from pkcs11_check.raw.types_std import (
    CK_ASYNC_DATA,
    CK_OBJECT_HANDLE,
    CK_SESSION_INFO,
    CK_ULONG,
    CKA_CLASS,
    CKA_DECRYPT,
    CKA_EC_PARAMS,
    CKA_ENCRYPT,
    CKA_ID,
    CKA_KEY_TYPE,
    CKA_MODULUS_BITS,
    CKA_PUBLIC_EXPONENT,
    CKA_SIGN,
    CKA_TOKEN,
    CKA_VALUE_LEN,
    CKA_VERIFY,
    CKF_ASYNC_SESSION,
    CKF_DIGEST,
    CKF_ENCRYPT,
    CKF_SIGN,
    CKF_VERIFY,
    CKK_AES,
    CKM_AES_KEY_GEN,
    CKM_EC_KEY_PAIR_GEN,
    CKM_RSA_PKCS_KEY_PAIR_GEN,
    CKM_SHA3_256,
    CKM_SHA256,
    CKM_SHA384,
    CKM_SHA512,
    CKM_SHA_1,
    CKO_PRIVATE_KEY,
    CKO_PUBLIC_KEY,
    CKO_SECRET_KEY,
    CKR_BUFFER_TOO_SMALL,
    CKR_ENCRYPTED_DATA_INVALID,
    CKR_ENCRYPTED_DATA_LEN_RANGE,
    CKR_FUNCTION_CANCELED,
    CKR_FUNCTION_NOT_SUPPORTED,
    CKR_OBJECT_HANDLE_INVALID,
    CKR_OK,
    CKR_OPERATION_ACTIVE,
    CKR_OPERATION_CANCEL_FAILED,
    CKR_OPERATION_NOT_INITIALIZED,
    CKR_PENDING,
    CKR_SAVED_STATE_INVALID,
    CKR_SESSION_CLOSED,
    CKR_SESSION_HANDLE_INVALID,
    CKR_STATE_UNSAVEABLE,
)
from pkcs11_check.testcases._async_operation import (
    ASYNCHRONOUS,
    NOT_OFFERED,
    Call,
    Output,
    Session,
    ask,
    asynchronous_session,
    function_name,
    open_asynchronous,
    require_ok,
    token_offers_it,
    wait_in_turn,
)
from pkcs11_check.testcases._block_cipher import BlockCipher, block_cipher_or_skip
from pkcs11_check.testcases._error_tuples import NO_ROOM_RVS
from pkcs11_check.testcases._further_session import further_or_own_session
from pkcs11_check.testcases._generated_iv import key_with_value
from pkcs11_check.testcases._kept_keys import KeptKeys
from pkcs11_check.testcases._named_length import MAX_QUERY_EXCESS
from pkcs11_check.testcases._probes.runner import default_probe_timeout, run_probe
from pkcs11_check.testcases._signature_policy import SIGNATURE_REJECT_RVS
from pkcs11_check.testcases._signature_schemes import MESSAGES, Scheme
from pkcs11_check.testcases._subprocess_preamble import pin_from_config
from pkcs11_check.testcases._subprocess_result import assert_subprocess_completed
from pkcs11_check.testcases._usable_sizes import (
    AES,
    EC,
    RSA,
    SIZE_REFUSED_RVS,
    SIZES,
    expected_size,
    with_usable_size,
)
from pkcs11_check.testcases.ckr._subprocess import refused_start
from pkcs11_check.testcases.conftest import (
    classify_negative_rv,
    classify_refusal,
    fail_for_a_vendor_code,
    gen_aes_key_or_xfail,
    skip_refused,
)

pytestmark = [pytest.mark.v32, pytest.mark.full, pytest.mark.needs_function("C_AsyncComplete")]

_NOTHING_PENDING = (
    "none of the operations that this test started was pending, so there was none to cancel or "
    "to hand over"
)

#: One that hashes at once is enough: these tests are not about the hash.
_DIGESTS = {
    int(CKM_SHA256): "sha256",
    int(CKM_SHA384): "sha384",
    int(CKM_SHA512): "sha512",
    int(CKM_SHA3_256): "sha3_256",
    int(CKM_SHA_1): "sha1",
}
_SIGNATURE_FAMILIES = ("HMAC", "ECDSA", "EDDSA", "RSA_PKCS", "ML_DSA")


def _data(number: int) -> bytes:
    """Whole blocks, different for each ``number``. Not many: a token may refuse more in a call."""
    return hashlib.shake_128(f"asynchronous {number}".encode()).digest(256)


def _same_bytes(
    mechanism: int, function: str, what: str, expected: bytes
) -> Callable[[bytes], None]:
    def check(value: bytes) -> None:
        if value != expected:
            _wrong(mechanism, function, what, "its bytes differ from the right result")

    return check


def _wrong(mechanism: int, function: str, what: str, why: str) -> NoReturn:
    name = ckm_name(mechanism)
    fail_as(
        "wrong_result",
        kind="crypto",
        label=f"{name}: {what}",
        operation=function,
        mechanism=name,
        summary=f"{name}: {what} from {function} is wrong: {why}",
    )


class Work(Protocol):
    """What a session does and this host can judge."""

    @property
    def function(self) -> str: ...
    def begin(self, rs: Any, session: Session) -> None: ...
    def start(self, session: Session) -> Call: ...
    def deliver(self, rs: Any, session: Session, call: Call) -> object: ...


@dataclass(frozen=True)
class Operation:
    """An operation that a C_...Init begins and one call with an output buffer ends."""

    what: str
    mechanism: int
    begins: str
    function: str
    packed: Callable[[], PackedMechanism]
    data: bytes
    size: int
    check: Callable[[bytes], None]
    key: int | None = None
    #: The right result, if this host can calculate it.
    right: bytes | None = None

    def begin(self, rs: Any, session: Session) -> None:
        packed = self.packed()
        key = () if self.key is None else (self.key,)
        call = session.run(self.begins, packed.byref(), *key, keep=packed)
        require_ok(rs, call, self.mechanism, self.what)
        for each in key:
            key_login.log_in(
                rs.raw, session.sh, each, lambda *args: session.run("C_Login", *args).rv
            )

    def start(self, session: Session, room: int | None = None) -> Call:
        """Start the last call, with a buffer of ``room`` bytes instead of a large enough one."""
        call = self._call(session, self.size if room is None else room)
        if room is None and self.function == "C_Decrypt" and call.rv == CKR_BUFFER_TOO_SMALL:
            # A token may know the length of a plaintext only at the end (section 5.2).
            if self.size < call.size <= self.size + MAX_QUERY_EXCESS:
                call = self._call(session, call.size)
        return call

    def _call(self, session: Session, room: int) -> Call:
        data = to_ubyte_buf(self.data)
        return session.start(self.function, data, len(self.data), output=Output(room))

    def deliver(self, rs: Any, session: Session, call: Call) -> Call:
        """Wait for ``call`` and judge its result. Returns the call that gave it."""
        session.finish(call)
        if self.key is not None and key_login.wanted(rs.raw, session.sh, self.key, call.rv):
            self.begin(rs, session)
            call = session.finish(self.start(session))
        require_ok(rs, call, self.mechanism, self.what)
        if call.size != self.size:
            size = "ulValue" if call.result is not None else "the length"
            why = f"{size} is {call.size}, but the result has {self.size} bytes"
            _wrong(self.mechanism, self.function, self.what, why)
        self.check(call.value())
        return call


_USES: dict[int, Any] = {CKA_TOKEN: False, CKA_ENCRYPT: True, CKA_DECRYPT: True}
_VERIFIES: dict[int, Any] = {CKA_VERIFY: True, CKA_TOKEN: False}
_SIGNS: dict[int, Any] = {CKA_SIGN: True, CKA_TOKEN: False}


class _KeyKind(NamedTuple):
    """A mechanism that makes keys, and its templates for one of the sizes that it may have."""

    mechanism: int
    sizes: str
    templates: Callable[[Any], tuple[dict[int, Any], ...]]
    classes: tuple[int, ...]


_KEYS = {
    "AES": _KeyKind(
        int(CKM_AES_KEY_GEN),
        AES,
        lambda bits: ({CKA_KEY_TYPE: CKK_AES, CKA_VALUE_LEN: bits // 8, **_USES},),
        (int(CKO_SECRET_KEY),),
    ),
    "EC": _KeyKind(
        int(CKM_EC_KEY_PAIR_GEN),
        EC,
        lambda name: ({CKA_EC_PARAMS: encode_named_curve_parameters(name), **_VERIFIES}, _SIGNS),
        (int(CKO_PUBLIC_KEY), int(CKO_PRIVATE_KEY)),
    ),
    "RSA": _KeyKind(
        int(CKM_RSA_PKCS_KEY_PAIR_GEN),
        RSA,
        lambda bits: (
            {CKA_MODULUS_BITS: bits, CKA_PUBLIC_EXPONENT: b"\x01\x00\x01", **_VERIFIES},
            _SIGNS,
        ),
        (int(CKO_PUBLIC_KEY), int(CKO_PRIVATE_KEY)),
    ),
}


class KeyGeneration:
    """C_GenerateKey or C_GenerateKeyPair, judged by the objects that the new handles name."""

    def __init__(self, kind: str) -> None:
        self.mechanism, self._sizes, self._templates, self._classes = _KEYS[kind]
        self.function = "C_GenerateKey" if len(self._classes) == 1 else "C_GenerateKeyPair"
        self._size = expected_size(self._sizes, SIZES[self._sizes][0], self.function)
        self._mark = uuid.uuid4().bytes
        self._handles = [CK_OBJECT_HANDLE(0) for _ in self._classes]

    def begin(self, rs: Any, session: Session) -> None:
        """One call does it all."""

    def start(self, session: Session) -> Call:
        mechanism = mech_simple(self.mechanism)
        templates = self._templates(self._size)
        packed = [template(*pack_attrs({**each, CKA_ID: self._mark})) for each in templates]
        attributes = [part for each in packed for part in (each.ptr, each.count)]
        handles = [byref(each) for each in self._handles]
        return session.start(
            self.function, mechanism.byref(), *attributes, *handles, keep=(mechanism, packed)
        )

    def deliver(self, rs: Any, session: Session, call: Call) -> None:
        """Wait for ``call``, judge its handles, and destroy the new keys."""
        session.finish(call)
        if call.rv in SIZE_REFUSED_RVS and self._takes_another_size(rs):
            call = self.start(session)
            session.finish(call)
        require_ok(rs, call, self.mechanism, "the new key")
        if call.result is None:
            found = [int(each.value) for each in self._handles]
        else:
            # The standard does not say which of the two fields has which key of a pair.
            both = [int(call.result.hObject), int(call.result.hAdditionalObject)]
            found = both[: len(self._classes)]
        told = [self._look_at(rs, handle) for handle in found]
        for handle, (_class, mark) in zip(found, told, strict=True):
            if mark == self._mark:
                destroy_quietly(rs.raw, rs.sh, handle)
        if any(mark not in (None, self._mark) for _class, mark in told):
            self._wrong_handle("it names another object than the new key")
        classes = {object_class for object_class, _mark in told}
        if None not in classes and classes != set(self._classes):
            self._wrong_handle(f"it names objects of the classes {classes}")

    def _takes_another_size(self, rs: Any) -> bool:
        """Whether the ordinary session makes this key, but only with another size."""

        def generate(size: Any) -> None:
            self._size = size
            call = self.start(Session(rs.raw, rs.sh, asynchronous=False))
            expect_rv(call.rv, CKR_OK, operation=self.function)
            for handle in self._handles:
                destroy_quietly(rs.raw, rs.sh, int(handle.value))

        refused = self._size
        try:
            with_usable_size(self._sizes, refused, generate, asked=self.function)
        except CkrAssertionError as exc:
            if exc.rv not in SIZE_REFUSED_RVS:
                raise
            self._size = refused  # no size works, so the caller judges the first answer
        return bool(self._size != refused)

    def _look_at(self, rs: Any, handle: int) -> tuple[Any, Any]:
        """CKA_CLASS and CKA_ID, or None for what the module does not tell.

        In the ordinary session: all sessions of an application see its session objects.
        """
        try:
            object_class = told_attribute(rs.raw, rs.sh, handle, CKA_CLASS)
            return object_class, told_attribute(rs.raw, rs.sh, handle, CKA_ID)
        except CkrAssertionError as exc:
            if exc.rv != CKR_OBJECT_HANDLE_INVALID:
                raise
        self._wrong_handle(f"it gave the handle {handle}, which names no object")

    def _wrong_handle(self, why: str) -> NoReturn:
        _wrong(self.mechanism, self.function, "the handle of the new key", why)


class Kit(KeptKeys):
    """What the tests of this file need: made when a test needs it, and then kept."""

    _offered: bool | None = None

    def offered(self) -> bool:
        if self._offered is None:
            self._offered = token_offers_it(self.rs)
        return self._offered

    def digest(self, number: int) -> Operation:
        mechanism = next((each for each in _DIGESTS if self.rs.has_mechanism(ckm_name(each))), None)
        if mechanism is None:
            names = ", ".join(ckm_name(each) for each in _DIGESTS)
            pytest.skip(f"the token lists none of these mechanisms: {names}")
        data = _data(number)
        right = hashlib.new(_DIGESTS[mechanism], data, usedforsecurity=False).digest()
        what = "the digest"
        return Operation(
            what,
            mechanism,
            "C_DigestInit",
            "C_Digest",
            lambda: mech_simple(mechanism),
            data,
            len(right),
            _same_bytes(mechanism, "C_Digest", what, right),
            right=right,
        )

    def _cipher(self, number: int) -> tuple[BlockCipher, int, bytes, bytes]:
        """A cipher, its key, a plaintext and the right ciphertext."""
        cipher = block_cipher_or_skip(self.rs)
        purpose = "key for asynchronous sessions"
        key, value = self._once(
            "AES",
            lambda: key_with_value(
                self.rs,
                int(CKK_AES),
                _USES,
                purpose,
                lambda: gen_aes_key_or_xfail(self.rs, 256, attrs=_USES, purpose=purpose),
            ),
        )
        plain = _data(number)
        if value is None:  # then the ordinary session tells what is right
            return cipher, key, plain, cipher.encrypt(self.rs, key, plain)
        mode = modes.CBC(cipher.iv) if cipher.iv else modes.ECB()  # nosec B305
        host = Cipher(algorithms.AES(value), mode).encryptor()
        return cipher, key, plain, host.update(plain) + host.finalize()

    def encryption(self, number: int) -> Operation:
        cipher, key, plain, right = self._cipher(number)
        what, mechanism = "the ciphertext", cipher.mechanism
        check = _same_bytes(mechanism, "C_Encrypt", what, right)
        return Operation(
            what,
            mechanism,
            "C_EncryptInit",
            "C_Encrypt",
            cipher.packed,
            plain,
            len(right),
            check,
            key,
        )

    def decryption(self, number: int) -> Operation:
        cipher, key, right, encrypted = self._cipher(number)
        what, mechanism = "the plaintext", cipher.mechanism
        check = _same_bytes(mechanism, "C_Decrypt", what, right)
        return Operation(
            what,
            mechanism,
            "C_DecryptInit",
            "C_Decrypt",
            cipher.packed,
            encrypted,
            len(right),
            check,
            key,
        )

    def scheme(self, family: str, flag: int) -> Scheme:
        found = self.listed(family, flag)
        if not found:
            use = "sign" if flag == CKF_SIGN else "verify"
            pytest.skip(f"the token lists no {family} mechanism of this test to {use}")
        return found[0]

    def signature_of(self, family: str, number: int) -> Operation:
        scheme = self.scheme(family, int(CKF_SIGN))
        key, message = self.key(scheme), MESSAGES[number]
        what = "the signature of an asynchronous session"
        return Operation(
            what,
            scheme.mechanism,
            "C_SignInit",
            "C_Sign",
            scheme.packed,
            message,
            key.size,
            lambda made: self.require_genuine(scheme, message, made, "C_Sign", what),
            key.sign,
        )

    def key_generation(self, kind: str, _number: int = 0) -> KeyGeneration:
        name = ckm_name(_KEYS[kind][0])
        if not self.rs.has_mechanism(name):
            pytest.skip(f"{name} not supported by the token")
        return KeyGeneration(kind)

    def _kinds(self, with_output: bool) -> Iterator[Callable[[int], Work]]:
        """The kinds of work, those with few calls first and the slow ones last."""
        yield self.digest
        yield self.encryption
        for family in ("ECDSA", "RSA_PKCS", "HMAC"):
            yield partial(self.signature_of, family)
        if not with_output:
            for kind in ("EC", "RSA"):
                yield partial(self.key_generation, kind)

    def pending(
        self, session: Session, *, with_output: bool = False
    ) -> tuple[Callable[[int], Work], Work, Call]:
        """Start work of one kind after the other until a call is pending, or skip."""
        for kind in self._kinds(with_output):
            try:
                work = kind(0)
            except pytest.skip.Exception:
                continue  # the token does not have that
            work.begin(self.rs, session)
            call = work.start(session)
            if call.pending:
                return kind, work, call
            work.deliver(self.rs, session, call)
        pytest.skip(_NOTHING_PENDING)


def _must_refuse(rv: int, expected: tuple[int, ...], *, label: str, operation: str) -> None:
    """Judge the answer about an operation that does not exist."""
    if rv in (CKR_OK, CKR_PENDING):
        fail_as(
            "accepted_invalid",
            kind="lifecycle",
            label=label,
            operation=operation,
            inherit_mechanism=False,
            expected=expected,
            actual=rv,
            summary=f"{label}: {operation} answered {ckr_name(rv)}",
        )
    classify_refusal(rv, expected, label=label, kind="lifecycle", operation=operation)


def _ask_again(session: Session, call: Call, first: CK_ASYNC_DATA) -> None:
    """C_AsyncComplete for a ``call`` whose result ``first`` the client already has.

    Nothing is left to complete, but the standard does not say how long a module keeps a
    result. It may give the same one again, and nothing else.
    """
    output = b"" if call.output is None else call.output.contents()
    again = CK_ASYNC_DATA()
    rv = ask(session.raw, session.sh, call.function, again)
    label = f"the result of {call.function} a second time"
    if rv != CKR_OK:
        _must_refuse(
            rv, (int(CKR_OPERATION_NOT_INITIALIZED),), label=label, operation="C_AsyncComplete"
        )
    elif bytes(again) != bytes(first) or (call.output and call.output.contents() != output):
        fail_as(
            "self_contradiction",
            kind="lifecycle",
            label=label,
            operation="C_AsyncComplete",
            inherit_mechanism=False,
            actual=rv,
            summary=f"{label}: C_AsyncComplete answered CKR_OK with another result than before",
        )
    else:
        note(
            f"C_AsyncComplete gave the same result a second time for {call.function}, and not "
            "CKR_OPERATION_NOT_INITIALIZED",
            ComplianceLevel.EXTENDED,
            reference="PKCS#11 v3.2 C_AsyncComplete",
        )


def _require_untouched(call: Call, contents: bytes, since: str) -> None:
    """The module must not write into the buffer of ``call`` any more."""
    if call.output is not None and call.output.contents() != contents:
        fail_as(
            "self_contradiction",
            kind="policy",
            label=f"output buffer of {call.function} after {since}",
            operation=call.function,
            inherit_mechanism=False,
            summary=f"the module wrote into the output buffer of {call.function} after {since}, "
            "when the client may have freed it",
        )


@pytest.fixture(scope="module")
def _kept_kit() -> Kit:
    return Kit()


@pytest.fixture
def any_kit(p11_module_session: Any, _p11_module_session_holder: Any, _kept_kit: Kit) -> Kit:
    """For the session of this test, also if the token does not offer asynchronous sessions."""
    rs = p11_module_session
    _kept_kit.use(rs, lambda: (rs.sh, _p11_module_session_holder.reopen_count))
    return _kept_kit


@pytest.fixture
def kit(any_kit: Kit) -> Kit:
    if not any_kit.offered():
        pytest.skip(NOT_OFFERED)
    return any_kit


class TestTheSession:
    """The flags of the token and of the session, and the end of a session."""

    def test_the_flags_agree(self, any_kit: Kit) -> None:
        """CKF_ASYNC_SESSION_SUPPORTED, C_OpenSession and C_GetSessionInfo tell the same."""
        rs = any_kit.rs
        if not any_kit.offered():
            self._without_an_offer(rs)
        with asynchronous_session(rs) as session:
            info = CK_SESSION_INFO()
            call = session.run("C_GetSessionInfo", byref(info), keep=info)
            if call.rv != CKR_OK:
                fail_as(
                    "self_contradiction",
                    kind="lifecycle",
                    label="C_GetSessionInfo in an asynchronous session",
                    operation="C_GetSessionInfo",
                    inherit_mechanism=False,
                    expected=CKR_OK,
                    actual=call.rv,
                    summary=f"C_GetSessionInfo returned {ckr_name(call.rv)} in the new session",
                )
            self._judge_flag(int(info.flags), asynchronous=True)
        self._judge_flag(get_session_info(rs.raw, rs.sh)["flags"], asynchronous=False)

    @staticmethod
    def _without_an_offer(rs: Any) -> None:
        """C_OpenSession "should" refuse the flag then, so CKR_OK is no fault."""
        try:
            sh = open_session(rs.raw, rs.slot_id, ASYNCHRONOUS)
        except CkrAssertionError as exc:
            skip_refused(exc.rv, NOT_OFFERED, label="CKF_ASYNC_SESSION", operation="C_OpenSession")
        close_session_quietly(rs.raw, sh)
        note(
            "the token does not set CKF_ASYNC_SESSION_SUPPORTED, but C_OpenSession took "
            "CKF_ASYNC_SESSION; it should return CKR_SESSION_ASYNC_NOT_SUPPORTED",
            ComplianceLevel.STANDARD,
            reference="PKCS#11 v3.2 C_OpenSession",
        )
        pytest.skip(NOT_OFFERED)

    @staticmethod
    def _judge_flag(flags: int, *, asynchronous: bool) -> None:
        if bool(flags & CKF_ASYNC_SESSION) == asynchronous:
            return
        opened, shown = ("with", "does not show") if asynchronous else ("without", "shows")
        fail_as(
            "self_contradiction",
            kind="metadata",
            label="CKF_ASYNC_SESSION in the session info",
            operation="C_GetSessionInfo",
            inherit_mechanism=False,
            actual=f"0x{flags:x}",
            summary=f"C_GetSessionInfo {shown} CKF_ASYNC_SESSION for a session that was opened "
            f"{opened} it",
        )

    def test_an_ordinary_session_beside_it_is_never_pending(self, kit: Kit) -> None:
        """The same calls in a session without the flag, while an asynchronous one works."""
        rs = kit.rs
        with asynchronous_session(rs) as session:
            work = kit.digest(0)
            work.begin(rs, session)
            call = work.start(session)
            with further_or_own_session(rs, held=2) as sh:
                ordinary = Session(rs.raw, sh, asynchronous=False)
                beside = kit.digest(1)
                beside.begin(rs, ordinary)
                beside.deliver(rs, ordinary, beside.start(ordinary))
            work.deliver(rs, session, call)

    def test_closing_it_ends_a_pending_operation(self, kit: Kit) -> None:
        """C_CloseSession cancels the operation, and the client may free the memory."""
        rs = kit.rs
        session = open_asynchronous(rs)
        closed = False
        try:
            kind, _work, call = kit.pending(session)
            rv = session.close()
            closed = rv == CKR_OK
        finally:
            if not closed:
                close_session_quietly(rs.raw, session.sh)
        if not closed:
            fail_as(
                "self_contradiction",
                kind="lifecycle",
                label="C_CloseSession with a pending operation",
                operation="C_CloseSession",
                inherit_mechanism=False,
                expected=CKR_OK,
                actual=rv,
                summary=f"C_CloseSession returned {ckr_name(rv)} while {call.function} was "
                "pending, but it has to cancel that",
            )
        contents = b"" if call.output is None else call.output.contents()
        _must_refuse(
            ask(rs.raw, session.sh, call.function, CK_ASYNC_DATA()),
            (int(CKR_SESSION_HANDLE_INVALID), int(CKR_SESSION_CLOSED)),
            label=f"the result of {call.function} after the end of its session",
            operation="C_AsyncComplete",
        )
        with asynchronous_session(rs) as following:
            work = kind(1)
            work.begin(rs, following)
            work.deliver(rs, following, work.start(following))
        _require_untouched(call, contents, "C_CloseSession")


class TestResults:
    """Every function gives the right result, at once or later."""

    @staticmethod
    def _require_one_result(kit: Kit, session: Session, operation: Operation) -> None:
        operation.begin(kit.rs, session)
        call = operation.deliver(kit.rs, session, operation.start(session))
        if call.result is not None:
            _ask_again(session, call, call.result)

    def test_digest(self, kit: Kit) -> None:
        with asynchronous_session(kit.rs) as session:
            self._require_one_result(kit, session, kit.digest(0))

    def test_digest_in_parts(self, kit: Kit) -> None:
        """C_DigestInit and C_DigestUpdate have no result, so C_AsyncComplete gets NULL_PTR."""
        rs, whole = kit.rs, kit.digest(0)
        with asynchronous_session(rs) as session:

            def step(function: str, *args: Any, keep: object = None) -> None:
                call = session.start(function, *args, keep=keep)
                session.finish(call, without_result=True)
                require_ok(rs, call, whole.mechanism, "a digest in parts")

            packed = whole.packed()
            step("C_DigestInit", packed.byref(), keep=packed)
            for part in (whole.data[:100], whole.data[100:]):
                step("C_DigestUpdate", to_ubyte_buf(part), len(part))
            whole.deliver(rs, session, session.start("C_DigestFinal", output=Output(whole.size)))

    def test_encryption(self, kit: Kit) -> None:
        with asynchronous_session(kit.rs) as session:
            self._require_one_result(kit, session, kit.encryption(0))

    def test_decryption(self, kit: Kit) -> None:
        with asynchronous_session(kit.rs) as session:
            self._require_one_result(kit, session, kit.decryption(0))

    @pytest.mark.parametrize("family", _SIGNATURE_FAMILIES)
    def test_signature(self, kit: Kit, family: str) -> None:
        with asynchronous_session(kit.rs) as session:
            self._require_one_result(kit, session, kit.signature_of(family, 0))

    @pytest.mark.parametrize("family", _SIGNATURE_FAMILIES)
    def test_verification(self, kit: Kit, family: str) -> None:
        """A genuine signature is accepted, and the same one for another message is not."""
        rs = kit.rs
        with asynchronous_session(rs) as session:
            scheme = kit.scheme(family, int(CKF_VERIFY))
            signature, key = kit.signature(scheme, MESSAGES[0]), kit.key(scheme).verify

            def verify(message: bytes) -> Call:
                packed = scheme.packed()
                call = session.run("C_VerifyInit", packed.byref(), key, keep=packed)
                require_ok(rs, call, scheme.mechanism, "a verification")
                data, given = to_ubyte_buf(message), to_ubyte_buf(signature)
                return session.run("C_Verify", data, len(message), given, len(signature))

            require_ok(rs, verify(MESSAGES[0]), scheme.mechanism, "a genuine signature")
            classify_negative_rv(
                verify(MESSAGES[1]).rv,
                SIGNATURE_REJECT_RVS,
                label=f"{scheme.name}: the signature of another message",
                kind="crypto",
                operation="C_Verify",
                mechanism=scheme.name,
            )

    @pytest.mark.parametrize("kind", list(_KEYS))
    def test_generated_key(self, kit: Kit, kind: str) -> None:
        """CK_ASYNC_DATA has the handles, hAdditionalObject for the second key of a pair."""
        with asynchronous_session(kit.rs) as session:
            work = kit.key_generation(kind)
            call = session.finish(work.start(session))
            if call.rv in NO_ROOM_RVS and kit.give_back():
                call = work.start(session)
            work.deliver(kit.rs, session, call)


#: How a check can end early. A skip for one session must not cover a fault of another one.
_WORST_FIRST: tuple[type[BaseException], ...] = (
    pytest.fail.Exception,
    CkrAssertionError,
    pytest.xfail.Exception,
    pytest.skip.Exception,
)


def _cancel(session: Session, flags: int) -> int:
    return session.finish(session.start("C_SessionCancel", flags), without_result=True).rv


class TestTwoSessions:
    """Two asynchronous sessions that do the same function at the same time."""

    def test_each_session_gets_its_own_result(self, kit: Kit) -> None:
        """Two digests, started one after the other and asked for in turn, the later one first.

        Then once more with the earlier one first: a module that takes the oldest or the newest
        call of this name, whatever the session is, gives right results in one of the orders.
        At last one of two digests is canceled, and the other one has to go on.
        """
        rs = kit.rs
        with (
            asynchronous_session(rs, tell=False) as first,
            asynchronous_session(rs, tell=False) as second,
        ):
            pending = self._two_digests(kit, (first, second), (0, 1), later_first=True)
            if pending == 2:
                self._two_digests(kit, (first, second), (2, 3), later_first=False)
                if "C_SessionCancel" in rs.raw.available_function_names():
                    self._cancel_one_of_two(kit, first, second)
                return
        note(
            f"{'only one' if pending else 'none'} of the two digests in two asynchronous sessions "
            "was pending, so this test did not see two operations at the same time",
            ComplianceLevel.STANDARD,
            reference="PKCS#11 v3.2 C_AsyncComplete",
        )

    @staticmethod
    def _start_two(
        kit: Kit, sessions: tuple[Session, Session], numbers: tuple[int, int]
    ) -> tuple[list[Operation], list[Call]]:
        works = [kit.digest(number) for number in numbers]
        for session, work in zip(sessions, works, strict=True):
            work.begin(kit.rs, session)
        return works, [work.start(each) for each, work in zip(sessions, works, strict=True)]

    def _cancel_one_of_two(self, kit: Kit, kept: Session, canceled: Session) -> None:
        """`TestCancel` judges what C_SessionCancel does in its own session."""
        works, calls = self._start_two(kit, (kept, canceled), (4, 5))
        rv = _cancel(canceled, int(CKF_DIGEST))
        (judge,) = wait_in_turn([(kept, calls[0])])
        if rv == CKR_OK and calls[0].rv in (CKR_OPERATION_NOT_INITIALIZED, CKR_FUNCTION_CANCELED):
            fail_as(
                "self_contradiction",
                kind="lifecycle",
                label="C_SessionCancel and the operation of another session",
                operation="C_SessionCancel",
                inherit_mechanism=False,
                expected=CKR_OK,
                actual=calls[0].rv,
                summary="C_SessionCancel in one session also ended the pending C_Digest of another "
                f"session: C_AsyncComplete answered {ckr_name(calls[0].rv)} there",
            )
        judge()
        works[0].deliver(kit.rs, kept, calls[0])

    def _two_digests(
        self,
        kit: Kit,
        sessions: tuple[Session, Session],
        numbers: tuple[int, int],
        *,
        later_first: bool,
    ) -> int:
        """Start both, collect both and judge both. Returns how many were pending."""
        works, calls = self._start_two(kit, sessions, numbers)
        pending = sum(call.pending for call in calls)
        order = (1, 0) if later_first else (0, 1)
        judges = wait_in_turn([(sessions[each], calls[each]) for each in order])
        problems: list[BaseException] = []
        for each, judge in zip(order, judges, strict=True):
            work, call, other = works[each], calls[each], works[1 - each].right
            try:
                judge()
                if call.rv == CKR_OK and call.value() == other:
                    why = "it belongs to the data of another session"
                    _wrong(work.mechanism, work.function, work.what, why)
                work.deliver(kit.rs, sessions[each], call)
            except _WORST_FIRST as exc:
                problems.append(exc)  # the other result is judged as well
        for kind in _WORST_FIRST:
            for problem in problems:
                if isinstance(problem, kind):
                    raise problem
        return pending


class TestErrors:
    """An error comes at once or later, but it is never lost."""

    @pytest.mark.parametrize("kind", ["digest", "encryption", "signature"])
    def test_a_short_buffer_is_refused_at_once(self, kit: Kit, kind: str) -> None:
        """The module "must return CKR_BUFFER_TOO_SMALL" and "cannot return CKR_PENDING"."""
        rs = kit.rs
        with asynchronous_session(rs) as session:
            if kind == "signature":
                families = [each for each in _SIGNATURE_FAMILIES if kit.listed(each, int(CKF_SIGN))]
                operation = kit.signature_of(next(iter(families), _SIGNATURE_FAMILIES[0]), 0)
            else:
                operation = kit.digest(0) if kind == "digest" else kit.encryption(0)
            operation.begin(rs, session)
            call = operation.start(session, operation.size - 1)
            if call.rv != CKR_BUFFER_TOO_SMALL:
                self._judge_short_buffer(call, operation)
            # That did not end the operation.
            operation.deliver(rs, session, operation.start(session))

    @staticmethod
    def _judge_short_buffer(call: Call, operation: Operation) -> None:
        function, rv = call.function, call.rv
        label = f"{function} with a buffer that is one byte too short"
        if rv in (CKR_OK, CKR_PENDING):
            fail_as(
                "accepted_invalid",
                kind="lifecycle",
                label=label,
                operation=function,
                mechanism=ckm_name(operation.mechanism),
                expected=CKR_BUFFER_TOO_SMALL,
                actual=rv,
                summary=f"{label}: it answered {ckr_name(rv)} instead of CKR_BUFFER_TOO_SMALL",
            )
        fail_for_a_vendor_code(rv, int(CKR_BUFFER_TOO_SMALL), label=label, operation=function)
        xfail_as(
            "honest_deviation",
            label=label,
            operation=function,
            mechanism=ckm_name(operation.mechanism),
            expected=CKR_BUFFER_TOO_SMALL,
            actual=rv,
            summary=f"{label}: refused with {ckr_name(rv)} instead of CKR_BUFFER_TOO_SMALL",
        )

    def test_an_error_reaches_the_client(self, kit: Kit) -> None:
        """A ciphertext that is no whole number of blocks. pValue still gives the buffer back."""
        rs = kit.rs
        with asynchronous_session(rs) as session:
            operation = kit.decryption(0)
            operation.begin(rs, session)
            data = operation.data[:15]
            output = Output(operation.size)
            call = session.run("C_Decrypt", to_ubyte_buf(data), len(data), output=output)
            classify_refusal(
                call.rv,
                (CKR_ENCRYPTED_DATA_LEN_RANGE, CKR_ENCRYPTED_DATA_INVALID),
                label="15 bytes for a block cipher in an asynchronous session",
                kind="crypto",
                operation="C_Decrypt",
                mechanism=ckm_name(operation.mechanism),
            )


def _identifier(rs: Any, session: Session, work: Work, call: Call) -> int | None:
    """The identifier of the pending ``call``, or None if the module does not hand it over."""
    number = CK_ULONG(0)
    name = function_name(work.function)
    rv = int(rs.raw.C_AsyncGetID(session.sh, name, byref(number)))
    if rv == CKR_OK:
        return int(number.value)
    work.deliver(rs, session, call)  # it is still an operation of this session
    if rv == CKR_FUNCTION_NOT_SUPPORTED:
        pytest.skip("C_AsyncGetID returns CKR_FUNCTION_NOT_SUPPORTED")
    classify_negative_rv(
        rv,
        (CKR_STATE_UNSAVEABLE,),
        label=f"the identifier of a pending {work.function}",
        kind="lifecycle",
        operation="C_AsyncGetID",
    )
    note(
        "C_AsyncGetID answered CKR_STATE_UNSAVEABLE, so no other session can take an operation",
        ComplianceLevel.STANDARD,
        reference="PKCS#11 v3.2 C_AsyncGetID",
    )
    return None


def _record_join_needs_init(function: str, refused: int) -> None:
    record_as(
        "honest_deviation",
        kind="lifecycle",
        label=f"C_AsyncJoin for {function} in a new session",
        operation="C_AsyncJoin",
        inherit_mechanism=False,
        expected=CKR_OK,
        actual=refused,
        summary=f"C_AsyncJoin for {function} returned {ckr_name(refused)} in a new session and "
        f"worked only after {function}Init there, which the standard does not ask for",
    )


def _join_is_refused(function: str, rv: int, where: str) -> None:
    xfail_as(
        "not_operational",
        kind="lifecycle",
        label=f"C_AsyncJoin for {function} {where}",
        operation="C_AsyncJoin",
        inherit_mechanism=False,
        expected=CKR_OK,
        actual=rv,
        summary=f"C_AsyncGetID gave an identifier for {function}, but C_AsyncJoin refuses it "
        f"{where} with {ckr_name(rv)}",
    )


#: The flag that cancels the operation of a function, see `Kit.pending` with an output.
_CANCELS = {
    "C_Digest": int(CKF_DIGEST),
    "C_Encrypt": int(CKF_ENCRYPT),
    "C_Sign": int(CKF_SIGN),
}


@pytest.mark.needs_function("C_SessionCancel")
class TestCancel:
    """C_SessionCancel for a pending operation, "including those whose ID has been retrieved"."""

    @pytest.mark.parametrize(
        "identified",
        [
            pytest.param(False, id="without_identifier"),
            pytest.param(
                True, id="with_identifier", marks=pytest.mark.needs_function("C_AsyncGetID")
            ),
        ],
    )
    def test_a_canceled_operation_gives_no_result(self, kit: Kit, identified: bool) -> None:
        """If the module says CKR_OK, the client frees its buffers and starts something else."""
        rs = kit.rs
        with asynchronous_session(rs) as session:
            kind, work, call = kit.pending(session, with_output=True)
            assert isinstance(work, Operation) and call.output is not None
            number = _identifier(rs, session, work, call) if identified else None
            if identified and number is None:
                pytest.skip("C_AsyncGetID gave no identifier, so there was none to cancel")
            rv = _cancel(session, _CANCELS[work.function])
            if rv != CKR_OK:
                if number is None:
                    work.deliver(rs, session, call)  # it is still an operation of this session
                self._not_canceled(work.function, rv)
                return
            contents = call.output.contents()
            self._must_be_gone(rs, session, work, call.output, "C_AsyncComplete")
            self._do_the_next(rs, session, kind(1))
            if number is not None:
                self._join_canceled(rs, session, work, number)
            _require_untouched(call, contents, "C_SessionCancel")

    def test_no_flag_cancels_nothing(self, kit: Kit) -> None:
        """Without a flag "the session state will not be modified", and the result still comes."""
        rs = kit.rs
        with asynchronous_session(rs) as session:
            _kind, work, call = kit.pending(session, with_output=True)
            rv = _cancel(session, 0)
            work.deliver(rs, session, call)
            if rv != CKR_OK:
                self._not_canceled(work.function, rv, without_flags=True)

    @staticmethod
    def _not_canceled(function: str, rv: int, *, without_flags: bool = False) -> None:
        if rv == CKR_FUNCTION_NOT_SUPPORTED:
            pytest.skip("C_SessionCancel returns CKR_FUNCTION_NOT_SUPPORTED")
        classify_negative_rv(
            rv,
            () if without_flags else (CKR_OPERATION_CANCEL_FAILED,),
            label=f"C_SessionCancel {'without flags ' * without_flags}for a pending {function}",
            kind="lifecycle",
            operation="C_SessionCancel",
        )
        note(
            f"C_SessionCancel answered CKR_OPERATION_CANCEL_FAILED for a pending {function}, so "
            "this test did not see a canceled operation",
            ComplianceLevel.STANDARD,
            reference="PKCS#11 v3.2 C_SessionCancel",
        )

    def _must_be_gone(
        self, rs: Any, session: Session, work: Operation, output: Output, asked: str
    ) -> None:
        """Ask for the result of the canceled operation. ``asked`` tells how."""
        function = work.function
        call, waited = session.ask_about_ended(function, output)
        if call.rv not in (CKR_OK, CKR_PENDING):
            self._judge_refused(function, call.rv, asked)
            return
        label = f"{function} after C_SessionCancel"
        if waited:
            then = "never ended" if call.pending else "gave the result"
            fail_as(
                "self_contradiction",
                kind="lifecycle",
                label=label,
                operation="C_SessionCancel",
                inherit_mechanism=False,
                actual=CKR_PENDING,
                summary=f"C_SessionCancel returned CKR_OK for a pending {function}, but {asked} "
                f"still answered CKR_PENDING for it and then {then}",
            )
        work.deliver(rs, session, call)
        # The standard ignores a flag for an operation that is not there, also with CKR_OK. The
        # test goes on: nothing else is excused by that.
        record_as(
            "honest_deviation",
            kind="lifecycle",
            label=label,
            operation="C_SessionCancel",
            inherit_mechanism=False,
            expected=CKR_OPERATION_NOT_INITIALIZED,
            actual=CKR_OK,
            summary=f"C_SessionCancel returned CKR_OK, but {asked} then gave the right result of "
            f"{function} at once. The work may have ended before the cancel, which cancels only a "
            "pending operation. But a client may already have freed the buffer after CKR_OK",
        )

    @staticmethod
    def _judge_refused(function: str, rv: int, asked: str) -> None:
        classify_refusal(
            rv,
            (CKR_OPERATION_NOT_INITIALIZED, CKR_FUNCTION_CANCELED, CKR_SAVED_STATE_INVALID),
            label=f"{function} after C_SessionCancel",
            kind="lifecycle",
            operation=asked,
        )

    @staticmethod
    def _do_the_next(rs: Any, session: Session, work: Work) -> None:
        try:
            work.begin(rs, session)
        except CkrAssertionError as exc:
            if exc.rv != CKR_OPERATION_ACTIVE:
                raise
            fail_as(
                "self_contradiction",
                kind="lifecycle",
                label=f"the next {work.function} after C_SessionCancel",
                operation="C_SessionCancel",
                inherit_mechanism=False,
                expected=CKR_OK,
                actual=exc.rv,
                summary=f"C_SessionCancel returned CKR_OK for a pending {work.function}, but "
                f"{work.function}Init then answered CKR_OPERATION_ACTIVE",
            )
        work.deliver(rs, session, work.start(session))

    def _join_canceled(self, rs: Any, session: Session, work: Operation, number: int) -> None:
        output = Output(work.size)
        joined = session.join(work.function, number, output)
        if joined.rv == CKR_OPERATION_NOT_INITIALIZED:
            # Not about the identifier, if the module wants an active operation for every join.
            work.begin(rs, session)
            joined = session.join(work.function, number, output)
        if joined.pending:
            self._must_be_gone(rs, session, work, output, "C_AsyncComplete after C_AsyncJoin")
        else:
            self._judge_refused(work.function, joined.rv, "C_AsyncJoin")


class TestHandover:
    """C_AsyncGetID and C_AsyncJoin: another session, or another run, gets the result."""

    @pytest.mark.needs_function("C_AsyncGetID")
    def test_a_new_session_takes_the_operation_over(self, kit: Kit) -> None:
        """Two operations with different data: each identifier leads to its own result."""
        rs = kit.rs
        handed: list[tuple[Operation, int]] = []
        freed: list[tuple[Call, bytes]] = []

        def hand_over(session: Session, work: Work, call: Call) -> None:
            number = _identifier(rs, session, work, call)
            if number is not None:
                assert isinstance(work, Operation) and call.output is not None
                handed.append((work, number))
                freed.append((call, call.output.contents()))

        with asynchronous_session(rs) as first:
            kind, one, call = kit.pending(first, with_output=True)
            hand_over(first, one, call)
            if not handed:
                return
            with asynchronous_session(rs) as second:
                two = kind(1)
                two.begin(rs, second)
                call = two.start(second)
                if call.pending:
                    self._ask_for_another_function(second, two.function)
                    hand_over(second, two, call)
                else:
                    two.deliver(rs, second, call)
        self._take_over(rs, handed)
        for call, contents in freed:
            _require_untouched(call, contents, "C_AsyncGetID")

    @staticmethod
    def _ask_for_another_function(session: Session, pending: str) -> None:
        absent = "C_Sign" if pending != "C_Sign" else "C_Digest"
        number = CK_ULONG(0)
        name = function_name(absent)
        _must_refuse(
            int(session.raw.C_AsyncGetID(session.sh, name, byref(number))),
            (int(CKR_OPERATION_NOT_INITIALIZED),),
            label=f"an identifier for {absent} while {pending} is pending",
            operation="C_AsyncGetID",
        )

    @staticmethod
    def _take_over(rs: Any, handed: list[tuple[Operation, int]]) -> None:
        """Join in the other order, so that the oldest operation is not simply the next one."""
        numbers = [number for _operation, number in handed]
        if len(set(numbers)) < len(numbers):
            fail_as(
                "self_contradiction",
                kind="lifecycle",
                label="identifiers of two pending operations",
                operation="C_AsyncGetID",
                inherit_mechanism=False,
                summary="C_AsyncGetID gave the same identifier for two pending operations",
            )
        refused: int | None = None
        with asynchronous_session(rs) as session:
            for operation, number in reversed(handed):
                begun = False
                if (operation, number) == handed[0]:
                    if refused is not None:
                        operation.begin(rs, session)
                        begun = True
                    unknown = max(numbers) ^ 0x5A5A5A5A
                    while unknown in numbers:
                        unknown += 1
                    _must_refuse(
                        session.join(operation.function, unknown, Output(operation.size)).rv,
                        (int(CKR_SAVED_STATE_INVALID),),
                        label="an identifier that C_AsyncGetID never gave",
                        operation="C_AsyncJoin",
                    )
                call = session.join(operation.function, number, Output(operation.size))
                if not call.pending and (not begun or call.rv == CKR_OPERATION_NOT_INITIALIZED):
                    refused = call.rv
                    operation.begin(rs, session)
                    call = session.join(operation.function, number, Output(operation.size))
                if not call.pending:
                    _join_is_refused(operation.function, call.rv, "in a new session")
                operation.deliver(rs, session, call)
        if refused is not None:
            _record_join_needs_init(handed[0][0].function, refused)

    @pytest.mark.needs_function("C_AsyncGetID")
    def test_the_operation_outlives_c_finalize(self, kit: Kit, p11_config: Any) -> None:
        """What C_AsyncGetID is for. In a process of its own: C_Finalize ends all sessions."""
        operation = kit.digest(0)
        context = "a digest that is completed after C_Finalize"
        result = run_probe(
            "async_handover",
            {
                "module_path": str(p11_config.module),
                "slot_id": p11_config.slot,
                "mechanism": operation.mechanism,
                "data": operation.data.hex(),
                "size": operation.size,
                "limit": default_probe_timeout() - 10,  # the rest is for the other calls
            },
            pin=pin_from_config(p11_config),
            coverage="session",
            interface=getattr(p11_config, "interface", "auto"),
        )
        refused = refused_start(result.stdout, context=context)
        if refused is not None:
            record(refused)
            raise_for_record(refused)
        assert_subprocess_completed(
            result.returncode, result.stdout, result.stderr, context=context
        )
        told = dict(line.split(":", 1) for line in result.stdout.splitlines() if ":" in line)
        if "SETUP_XFAIL" in told:
            xfail_as("not_operational", label=context, summary=f"{context}: {told['SETUP_XFAIL']}")
        if "NOT_PENDING" in told:
            pytest.skip(f"C_Digest was not pending: {told['NOT_PENDING']}")
        if "NOT_HANDED_OVER" in told:
            pytest.skip(f"C_AsyncGetID gave no identifier: {told['NOT_HANDED_OVER']}")
        joined = int(told["JOIN"], 16)
        if joined not in (CKR_OK, CKR_PENDING):
            _join_is_refused("C_Digest", joined, "after C_Finalize")
        completed = int(told["COMPLETE"], 16)
        if completed != CKR_OK:
            fail_as(
                "self_contradiction",
                kind="lifecycle",
                label=context,
                operation="C_AsyncComplete",
                inherit_mechanism=False,
                expected=CKR_OK,
                actual=completed,
                summary=f"C_AsyncJoin took the digest after C_Finalize, but C_AsyncComplete "
                f"answered {ckr_name(completed)}",
            )
        operation.check(bytes.fromhex(told["RESULT"]))
        if "JOIN_WITHOUT_INIT" in told:
            _record_join_needs_init("C_Digest", int(told["JOIN_WITHOUT_INIT"], 16))
