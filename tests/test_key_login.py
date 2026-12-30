"""A token may want a login for each use of a private key, although no test asked for that."""

# ruff: noqa: N802 -- the names of the PKCS#11 functions

from __future__ import annotations

import ctypes
from collections.abc import Callable
from types import SimpleNamespace
from typing import Any

import pytest

from pkcs11_check import classification, compliance
from pkcs11_check.raw import key_login, known_state
from pkcs11_check.raw import types_std as ck
from pkcs11_check.raw.api import RawPKCS11
from pkcs11_check.raw.bootstrap import close_session_quietly, login_user, open_session
from pkcs11_check.raw.pack import mech_simple
from pkcs11_check.raw.recipes import (
    copy_object,
    decrypt_multipart,
    decrypt_single,
    destroy_object,
    gen_rsa_keypair,
    set_attributes,
    sign_multipart,
    sign_recover_single,
    sign_single,
)
from pkcs11_check.raw.rv import CkrAssertionError
from pkcs11_check.testcases import (
    test_attribute_enforcement,
    test_message_crypto,
    test_signature_families,
)
from pkcs11_check.testcases._async_operation import Session
from pkcs11_check.testcases._message_operation import start_message
from pkcs11_check.testcases._probes import ckr_raw_buffer
from pkcs11_check.testcases._probes.session import ProbeContext
from pkcs11_check.testcases._signature_schemes import Scheme, SigningKey
from pkcs11_check.testcases.security import test_padding_oracle
from pkcs11_check.testcases.test_async_sessions import Operation
from tests._fake_token import decode_template
from tests.test_genuine_data import outcome

_PIN = b"4711-secret"
_RESULT = b"result!!"


class _Token:
    """Signs and decrypts, but only after a login of its own if the key says so.

    Faults: "default" sets CKA_ALWAYS_AUTHENTICATE on every private key without a word about it.
    "never enough" refuses the use of the key after the login as well. "refuses the login"
    answers it with CKR_PIN_INCORRECT, "no attribute" does not tell the attribute.
    """

    def __init__(self, *faults: str) -> None:
        self.faults = faults
        self.pin, self.user = _PIN, False
        self.objects: dict[int, dict[int, bytes]] = {}
        self.calls: list[str] = []
        #: The PIN of each login, with the type of the user.
        self.logins: list[tuple[int, bytes]] = []
        self.active: int | None = None
        self.confirmed = False
        self.raw = RawPKCS11(funclist_ptr=ctypes.addressof(ctypes.create_string_buffer(8192)))
        for name in [name for name in dir(self) if name.startswith("C_")]:
            self.raw._funcs[name] = self._counted(name)
        self.sh = open_session(self.raw, 5, ck.CKF_RW_SESSION | ck.CKF_SERIAL_SESSION)
        self.calls.clear()

    def _counted(self, name: str) -> Callable[..., int]:
        function = getattr(self, name)

        def call(*args: Any) -> int:
            self.calls.append(name)
            return int(function(*args))

        return call

    def C_OpenSession(self, _slot: int, _flags: int, _app: Any, _notify: Any, out: Any) -> int:
        out._obj.value = 3
        return ck.CKR_OK

    def C_CloseSession(self, _sh: int) -> int:
        self.user, self.objects = False, {}
        return ck.CKR_OK

    def C_Login(self, _sh: int, user: int, pin: Any, length: int) -> int:
        given = bytes(pin[:length])
        self.logins.append((int(user), given))
        if user == ck.CKU_CONTEXT_SPECIFIC:
            if self.active is None:
                return ck.CKR_OPERATION_NOT_INITIALIZED
            if "refuses the login" in self.faults or given != self.pin:
                return ck.CKR_PIN_INCORRECT
            if "breaks at the login" in self.faults:
                return ck.CKR_DEVICE_ERROR
            self.confirmed = True
            return ck.CKR_OK
        if given != self.pin:
            return ck.CKR_PIN_INCORRECT
        if self.user:
            return ck.CKR_USER_ALREADY_LOGGED_IN
        self.user = True
        return ck.CKR_OK

    def C_Logout(self, _sh: int) -> int:
        self.user = False
        return ck.CKR_OK

    def C_SetPIN(self, _sh: int, _old: Any, _old_len: int, new: Any, length: int) -> int:
        self.pin = bytes(new[:length])
        return ck.CKR_OK

    def _store(self, attrs: dict[int, bytes], out: Any) -> None:
        handle = 10 + len(self.objects)
        self.objects[handle] = attrs
        out._obj.value = handle

    def C_GenerateKeyPair(self, _sh: int, _mech: Any, *rest: Any) -> int:
        public, public_count, private, private_count, public_out, private_out = rest
        self._store(dict(decode_template(public, public_count)), public_out)
        attrs = dict(decode_template(private, private_count))
        default = b"\x01" if "default" in self.faults else b"\x00"
        self._store({ck.CKA_ALWAYS_AUTHENTICATE: default, **attrs}, private_out)
        return ck.CKR_OK

    def C_CopyObject(self, _sh: int, handle: int, attrs: Any, count: int, out: Any) -> int:
        self._store({**self.objects[handle], **dict(decode_template(attrs, count))}, out)
        return ck.CKR_OK

    def C_SetAttributeValue(self, _sh: int, handle: int, attrs: Any, count: int) -> int:
        self.objects[handle].update(decode_template(attrs, count))
        return ck.CKR_OK

    def C_DestroyObject(self, _sh: int, handle: int) -> int:
        del self.objects[handle]
        return ck.CKR_OK

    def C_GetAttributeValue(self, _sh: int, handle: int, attrs: Any, _count: int) -> int:
        asked = ctypes.cast(attrs, ctypes.POINTER(ck.CK_ATTRIBUTE))[0]
        value = self.objects[handle].get(int(asked.type))
        if value is None or "no attribute" in self.faults:
            asked.ulValueLen = ck.CK_UNAVAILABLE_INFORMATION
            return ck.CKR_ATTRIBUTE_TYPE_INVALID
        if asked.pValue:
            ctypes.memmove(asked.pValue, value, len(value))
        asked.ulValueLen = len(value)
        return ck.CKR_OK

    def _begin(self, _sh: int, _mech: Any, key: int) -> int:
        self.active, self.confirmed = key, False
        return ck.CKR_OK

    C_SignInit = C_DecryptInit = C_SignRecoverInit = C_MessageSignInit = _begin

    def _may_go_on(self) -> int:
        if self.active is None:
            return ck.CKR_OPERATION_NOT_INITIALIZED
        wants = self.objects[self.active].get(ck.CKA_ALWAYS_AUTHENTICATE) == b"\x01"
        enough = self.confirmed and "never enough" not in self.faults
        if not self.user or (wants and not enough):
            self.active = None
            return ck.CKR_USER_NOT_LOGGED_IN
        return ck.CKR_OK

    def _update(self, _sh: int, _data: Any, _length: int, *output: Any) -> int:
        if output:
            output[1]._obj.value = 0
        return self._may_go_on()

    C_SignUpdate = C_DecryptUpdate = _update

    def _end(self, *args: Any) -> int:
        *_ignored, out, length = args
        if (rv := self._may_go_on()) != ck.CKR_OK:
            return rv
        length._obj.value = len(_RESULT)
        if out:
            ctypes.memmove(out, _RESULT, len(_RESULT))
            self.active = None
        return ck.CKR_OK

    C_Sign = C_SignFinal = C_SignRecover = C_Decrypt = C_DecryptFinal = _end
    C_SignMessage = _end

    def C_SignMessageBegin(self, *_args: Any) -> int:
        return ck.CKR_OK if self.active is not None else ck.CKR_OPERATION_NOT_INITIALIZED

    def C_SignMessageNext(self, *args: Any) -> int:
        return self._may_go_on() if args[-1] is None else self._end(*args)

    def C_MessageSignFinal(self, _sh: int) -> int:
        self.active = None
        return ck.CKR_OK


def _key(token: _Token, attrs: dict[Any, Any] | None = None) -> int:
    return gen_rsa_keypair(token.raw, token.sh, 2048, private_attrs=attrs)[1]


def _logged_in(*faults: str) -> _Token:
    token = _Token(*faults)
    login_user(token.raw, token.sh, ck.CKU_USER, _PIN)
    return token


def _sign(token: _Token, key: int) -> bytes:
    return sign_single(token.raw, token.sh, key, ck.CKM_RSA_PKCS, b"data")


_USES: dict[str, Callable[[_Token, int], bytes]] = {
    "C_Sign": _sign,
    "C_SignUpdate": lambda token, key: sign_multipart(
        token.raw, token.sh, key, ck.CKM_SHA256_RSA_PKCS, [b"da", b"ta"]
    ),
    "C_SignRecover": lambda token, key: sign_recover_single(
        token.raw, token.sh, key, ck.CKM_RSA_PKCS, b"data"
    ),
    "C_Decrypt": lambda token, key: decrypt_single(
        token.raw, token.sh, key, ck.CKM_RSA_PKCS, bytes(256)
    ),
    "C_DecryptUpdate": lambda token, key: decrypt_multipart(
        token.raw, token.sh, key, ck.CKM_RSA_PKCS, [bytes(256)]
    ),
}
_AGAIN = (ck.CKU_CONTEXT_SPECIFIC, _PIN)


@pytest.mark.parametrize("function", list(_USES))
def test_a_key_that_wants_a_login_gets_it(function: str) -> None:
    compliance.clear_notes()
    token = _logged_in("default")
    key = _key(token)
    assert _USES[function](token, key) == _RESULT
    assert token.logins[1:] == [_AGAIN]
    assert token.calls.count("C_GetAttributeValue") == 1
    assert _USES[function](token, key) == _RESULT  # each use needs one, and it is known now
    assert token.logins[1:] == [_AGAIN, _AGAIN]
    assert token.calls.count("C_GetAttributeValue") == 1
    assert token.calls.count(function.replace("Update", "") + "Init") == 3
    assert [each.description for each in compliance.get_notes()] == [key_login.NOTE]


@pytest.mark.parametrize("function", list(_USES))
def test_other_tokens_get_no_further_call(function: str) -> None:
    token = _logged_in()
    key = _key(token)
    assert _USES[function](token, key) == _RESULT
    assert len(token.logins) == 1
    assert "C_GetAttributeValue" not in token.calls


def _refused(token: _Token, key: int) -> None:
    with pytest.raises(CkrAssertionError) as refusal:
        _sign(token, key)
    assert refusal.value.rv == ck.CKR_USER_NOT_LOGGED_IN


def test_a_key_that_a_test_asked_for_with_the_attribute_is_refused() -> None:
    token = _logged_in()
    _refused(token, _key(token, {ck.CKA_ALWAYS_AUTHENTICATE: True}))
    changed = _key(token)
    set_attributes(token.raw, token.sh, changed, {ck.CKA_ALWAYS_AUTHENTICATE: True})
    _refused(token, changed)
    asked = _key(token, {ck.CKA_ALWAYS_AUTHENTICATE: True})
    _refused(token, copy_object(token.raw, token.sh, asked, {}))
    assert len(token.logins) == 1


@pytest.mark.parametrize("attribute", ["no attribute", "false"])
def test_a_refusal_for_no_reason_stays(attribute: str) -> None:
    """The user is logged in, and the key does not say that it wants more."""
    token = _logged_in("default", attribute)
    key = _key(token)
    if attribute == "false":
        token.C_GetAttributeValue = lambda *_args: ck.CKR_OK  # type: ignore[method-assign]
        token.raw._funcs["C_GetAttributeValue"] = lambda *_args: ck.CKR_OK
    _refused(token, key)
    assert len(token.logins) == 1


def test_a_token_that_wants_ever_more_is_refused() -> None:
    token = _logged_in("default", "never enough")
    _refused(token, _key(token))
    assert token.logins[1:] == [_AGAIN]


def test_a_refused_login_is_never_repeated() -> None:
    token = _logged_in("default", "refuses the login")
    _refused(token, _key(token))
    _refused(token, _key(token))
    token.raw.C_Logout(token.sh)
    login_user(token.raw, token.sh, ck.CKU_USER, _PIN)
    _refused(token, _key(token))
    assert token.logins.count(_AGAIN) == 1


@pytest.mark.parametrize(
    ("fault", "code"),
    [("refuses the login", "CKR_PIN_INCORRECT"), ("breaks at the login", "CKR_DEVICE_ERROR")],
)
def test_the_refused_use_tells_what_the_login_returned(fault: str, code: str) -> None:
    """CKR_USER_NOT_LOGGED_IN alone would hide that the login broke."""
    token = _logged_in("default", fault)
    for _ in range(2):
        with pytest.raises(CkrAssertionError) as refusal:
            _sign(token, _key(token))
        assert refusal.value.rv == ck.CKR_USER_NOT_LOGGED_IN
        notes = [text for text in refusal.value.__notes__ if "CKU_CONTEXT_SPECIFIC" in text]
        assert len(notes) == 1 and code in notes[0]


@pytest.mark.parametrize(
    ("answer", "outcome", "reason"),
    [
        (ck.CKR_DEVICE_ERROR, "xfail", "not_operational"),
        (0x00000777, "fail", "self_contradiction"),
        (ck.CKR_PIN_INCORRECT, "fail", "self_contradiction"),
        (ck.CKR_USER_ALREADY_LOGGED_IN, "fail", "self_contradiction"),
        (ck.CKR_OK, None, None),
    ],
)
@pytest.mark.parametrize("function", list(_USES))
def test_a_login_that_is_refused_but_works_is_on_record(
    function: str, answer: int, outcome: str | None, reason: str | None
) -> None:
    """The use of the key succeeds then, so nothing else would tell about it."""
    token = _logged_in("default")
    key = _key(token)

    def login(*_args: Any) -> int:
        token.confirmed = True
        return int(answer)

    token.raw._funcs["C_Login"] = login
    classification.clear()
    assert _USES[function](token, key) == _RESULT
    records = classification.get_records()
    classification.clear()
    if outcome is None:
        assert not records
        return
    (record,) = records
    assert (record.outcome, record.reason, record.operation) == (outcome, reason, "C_Login")
    assert "CKU_CONTEXT_SPECIFIC" in (record.summary or "")


def test_a_login_without_an_operation_says_nothing_about_the_pin() -> None:
    token = _logged_in("default")
    key = _key(token)
    assert _sign(token, key) == _RESULT
    key_login.log_in(token.raw, token.sh, key)  # the token sees no operation
    assert _sign(token, key) == _RESULT


def test_without_a_pin_there_is_no_login() -> None:
    """Somebody else has logged in, for example at the reader."""
    token = _Token("default")
    token.user = True
    known_state.logged_in(token.sh, ck.CKU_USER)
    login_user(token.raw, token.sh, ck.CKU_USER, _PIN)  # CKR_USER_ALREADY_LOGGED_IN proves nothing
    token.logins.clear()
    _refused(token, _key(token))
    assert token.logins == []


def test_after_a_logout_there_is_no_login() -> None:
    token = _logged_in("default")
    key = _key(token)
    token.raw.C_Logout(token.sh)
    _refused(token, key)
    assert len(token.logins) == 1


def test_a_changed_pin_is_not_sent() -> None:
    token = _logged_in("default")
    new = b"new-pin"
    old, changed = (ctypes.create_string_buffer(pin, len(pin)) for pin in (_PIN, new))
    token.raw.C_SetPIN(token.sh, old, len(_PIN), changed, len(new))
    _refused(token, _key(token))
    assert len(token.logins) == 1
    token.raw.C_Logout(token.sh)
    login_user(token.raw, token.sh, ck.CKU_USER, new)
    assert _sign(token, _key(token)) == _RESULT
    assert token.logins[-1] == (ck.CKU_CONTEXT_SPECIFIC, new)


def test_a_new_key_with_the_handle_of_an_old_one_is_a_new_key() -> None:
    token = _logged_in("default")
    key = _key(token)
    assert _sign(token, key) == _RESULT
    destroy_object(token.raw, token.sh, key)
    token.objects.pop(key - 1)
    token.faults = ()
    assert _key(token) == key
    assert _sign(token, key) == _RESULT
    assert token.logins[1:] == [_AGAIN]
    close_session_quietly(token.raw, token.sh)
    assert not known_state.wants_login


def test_the_pin_does_not_show() -> None:
    _logged_in("default")
    assert key_login._pins
    assert "4711" not in repr(key_login._pins)


def _wrap(token: _Token) -> Any:
    return SimpleNamespace(raw=token.raw, sh=token.sh, slot_id=5)


_DATA = [b"da", b"ta"]
_RSA = ck.CKM_SHA256_RSA_PKCS


def _asynchronous(token: _Token, key: int) -> bytes:
    """The operation of the asynchronous tests, in an ordinary session."""
    session = Session(token.raw, token.sh, asynchronous=False)
    operation = Operation(
        "a signature",
        _RSA,
        "C_SignInit",
        "C_Sign",
        lambda: mech_simple(_RSA),
        b"data",
        len(_RESULT),
        lambda _made: None,
        key,
    )
    rs = _wrap(token)
    operation.begin(rs, session)
    return operation.deliver(rs, session, operation.start(session)).value()


#: Calls that no recipe makes. The answer to the first use decides there too.
_WITHOUT_RECIPE: dict[str, Callable[[_Token, int], object]] = {
    "message": lambda token, key: test_message_crypto._message_sign(
        _wrap(token), key, _RSA, b"data"
    ),
    "message in parts": lambda token, key: test_message_crypto._message_sign_multipart(
        _wrap(token), key, _RSA, _DATA
    ),
    "asynchronous": _asynchronous,
    "timed": lambda token, key: test_padding_oracle._timed_decrypt(
        token.raw, token.sh, key, ck.CKM_RSA_PKCS, bytes(256)
    )[1],
    "padding": lambda token, key: (
        test_padding_oracle._v15_decrypt_attempt(token.raw, token.sh, key, bytes(256)).rv
    ),
}


@pytest.mark.parametrize("name", list(_WITHOUT_RECIPE))
def test_calls_without_a_recipe(name: str) -> None:
    right = ck.CKR_OK if name in ("timed", "padding") else _RESULT
    token = _logged_in("default")
    key = _key(token)
    for number in (1, 2):
        assert _WITHOUT_RECIPE[name](token, key) == right
        assert token.logins[1:] == [_AGAIN] * number
    other = _logged_in()
    assert _WITHOUT_RECIPE[name](other, _key(other)) == right
    assert len(other.logins) == 1
    assert "C_GetAttributeValue" not in other.calls


def test_an_operation_of_messages() -> None:
    token = _logged_in("default")
    raw, sh, key, mech = token.raw, token.sh, _key(token), mech_simple(_RSA)
    assert start_message(raw, sh, "C_MessageSignInit", mech, key) == ck.CKR_OK
    assert not token.confirmed
    assert not key_login.wanted(raw, sh, key, ck.CKR_FUNCTION_FAILED)
    assert key_login.wanted(raw, sh, key, ck.CKR_USER_NOT_LOGGED_IN)
    assert start_message(raw, sh, "C_MessageSignInit", mech, key) == ck.CKR_OK
    assert token.confirmed


@pytest.mark.parametrize("in_parts", [False, True])
def test_signatures_of_many_messages(in_parts: bool) -> None:
    token = _logged_in("default")
    signer: Any = _Signer(_wrap(token), _key(token))
    scheme = Scheme(_RSA)
    tests = test_signature_families
    sign = tests._sign_message_in_parts if in_parts else tests._sign_message
    assert tests._start(signer, "C_MessageSignInit", [scheme]) is scheme
    rv = int(sign(signer.rs, b"a message of two parts", 64)[-2])
    assert rv == ck.CKR_USER_NOT_LOGGED_IN
    assert tests._started_with_login(signer, scheme, rv)
    assert sign(signer.rs, b"a message of two parts", 64)[-2:] == (ck.CKR_OK, _RESULT)
    assert not tests._started_with_login(signer, scheme, ck.CKR_OK)


@pytest.mark.parametrize("faults", [(), ("default",), ("default", "refuses the login")])
def test_a_probe_with_a_buffer_that_is_too_small(
    faults: tuple[str, ...], capsys: pytest.CaptureFixture[str]
) -> None:
    """The probe makes its key without a recipe, and CKR_BUFFER_TOO_SMALL keeps the operation."""

    class _Small(_Token):
        def C_Sign(self, _sh: int, _data: Any, _size: int, out: Any, length: Any) -> int:
            if (rv := self._may_go_on()) != ck.CKR_OK:
                return rv
            room, length._obj.value = length._obj.value, 256
            if room < 256:
                return ck.CKR_BUFFER_TOO_SMALL
            self.active = None
            return ck.CKR_OK

    token = _Small(*faults)
    login_user(token.raw, token.sh, ck.CKU_USER, _PIN)
    ctx = ProbeContext(token.raw, token.sh, 5, cleanup=lambda: None, module_path="")
    ckr_raw_buffer._sign_buffer_too_small(ctx)
    lines = capsys.readouterr().out.splitlines()
    if "refuses the login" in faults:  # then nothing is known about the buffer
        assert lines == [f"SETUP_REFUSED:C_Sign:0x{ck.CKR_USER_NOT_LOGGED_IN:08x}"]
    else:
        assert f"CKR:0x{ck.CKR_BUFFER_TOO_SMALL:08x}" in lines
        assert f"RETRY_CKR:0x{ck.CKR_OK:08x}" in lines
    assert token.calls.count("C_SignInit") == 1 + bool(faults)
    assert token.calls.count("C_GetAttributeValue") == bool(faults)
    assert token.logins[1:] == [_AGAIN] * bool(faults)
    assert _PIN.decode() not in str(lines)


class _Claims(_Token):
    """The key of `test_always_authenticate_readable`. Faults, besides those of `_Token`:

    "signs anyway" tells CKA_ALWAYS_AUTHENTICATE TRUE, but wants no login. "no such data"
    answers C_Sign with CKR_DATA_INVALID, "no signature" with CKR_OK and no byte.
    """

    #: The answers to C_SignInit by mechanism, if not CKR_OK, and the mechanisms of the token.
    refuses: dict[int, int]
    offers = ("SHA256_RSA_PKCS", "RSA_PKCS")

    def __init__(self, *faults: str) -> None:
        self.refuses, self.started, self.cancelled = {}, [], 0
        super().__init__("default", *faults)
        login_user(self.raw, self.sh, ck.CKU_USER, _PIN)
        self.calls.clear()

    def C_SignInit(self, sh: int, mech: Any, key: int) -> int:
        self.started.append(int(mech._obj.mechanism))
        rv = self.refuses.get(self.started[-1], ck.CKR_OK)
        return self._begin(sh, mech, key) if rv == ck.CKR_OK else rv

    def C_Sign(self, _sh: int, _data: Any, _size: int, _out: Any, length: Any) -> int:
        if "no such data" in self.faults:
            return ck.CKR_DATA_INVALID  # and the operation stays, against the standard
        if "signs anyway" not in self.faults and (rv := self._may_go_on()) != ck.CKR_OK:
            return rv
        length._obj.value = 0 if "no signature" in self.faults else 256
        self.active = None
        return ck.CKR_OK

    def C_SessionCancel(self, _sh: int, flags: int) -> int:
        assert flags == ck.CKF_SIGN
        self.active = None
        self.cancelled += 1
        return ck.CKR_OK

    def verdict(self) -> tuple[str, classification.Classification]:
        """The outcome of the test with this token, and its only record."""
        classification.clear()
        rs = SimpleNamespace(
            raw=self.raw,
            sh=self.sh,
            has_mechanism=lambda _name: True,
            has_mechanism_flag=lambda name, flag: name in self.offers and flag == ck.CKF_SIGN,
        )
        test = test_attribute_enforcement.TestAlwaysAuthenticate()
        ended = outcome(lambda: test.test_always_authenticate_readable(rs))
        [record] = classification.get_records()
        classification.clear()
        assert self.active is None
        assert self.objects == {}
        assert self.logins == [(ck.CKU_USER, _PIN)]  # none for the use of the key
        return ended, record


def test_a_default_that_the_token_enforces_is_a_deviation() -> None:
    token = _Claims()
    ended, record = token.verdict()
    assert (ended, record.reason, record.kind) == ("xfail", "honest_deviation", "policy")
    assert record.operation == "C_GetAttributeValue"
    assert "not checked" not in record.summary
    assert token.started == [ck.CKM_SHA256_RSA_PKCS]
    assert token.cancelled == 1


def test_a_default_that_the_token_does_not_enforce_is_a_failure() -> None:
    token = _Claims("signs anyway")
    ended, record = token.verdict()
    assert (ended, record.reason, record.kind) == ("fail", "self_contradiction", "policy")
    assert (record.operation, record.mechanism) == ("C_Sign", "CKM_SHA256_RSA_PKCS")
    assert (record.expected_ckr, record.actual_ckr) == (["CKR_USER_NOT_LOGGED_IN"], "CKR_OK")
    assert "reports CKA_ALWAYS_AUTHENTICATE TRUE but signs without the login" in record.summary
    assert token.calls.count("C_Sign") == 1


def test_no_signature_without_the_login_is_a_wrong_result() -> None:
    ended, record = _Claims("signs anyway", "no signature").verdict()
    assert (ended, record.reason, record.kind) == ("fail", "wrong_result", "crypto")


def test_another_answer_says_nothing_about_the_enforcement() -> None:
    token = _Claims("no such data")
    ended, record = token.verdict()
    assert (ended, record.reason) == ("xfail", "honest_deviation")
    assert "not checked: C_Sign (CKM_SHA256_RSA_PKCS) answered CKR_DATA_INVALID" in record.summary
    assert token.cancelled == 1


def test_a_mechanism_that_does_not_start_is_replaced() -> None:
    token = _Claims("signs anyway")
    token.refuses = {int(ck.CKM_SHA256_RSA_PKCS): ck.CKR_KEY_FUNCTION_NOT_PERMITTED}
    ended, record = token.verdict()
    assert (ended, record.mechanism) == ("fail", "CKM_RSA_PKCS")
    token.refuses[int(ck.CKM_RSA_PKCS)] = ck.CKR_MECHANISM_INVALID
    ended, record = token.verdict()
    assert (ended, record.reason) == ("xfail", "honest_deviation")
    assert "not checked: C_SignInit (CKM_RSA_PKCS) answered CKR_MECHANISM_INVALID" in record.summary


def test_a_token_without_a_mechanism_for_the_key() -> None:
    token = _Claims("signs anyway")
    token.offers = ()
    ended, record = token.verdict()
    assert (ended, record.reason) == ("xfail", "honest_deviation")
    assert "not checked: the token lists no" in record.summary
    assert token.started == []


class _Signer:
    """A `Signer` with one key."""

    def __init__(self, rs: Any, key: int) -> None:
        self.rs, self.unsupported = rs, set[str]()
        self._key = SigningKey(key, key, len(_RESULT), lambda *_args: None)

    def key(self, _scheme: Scheme) -> SigningKey:
        return self._key
