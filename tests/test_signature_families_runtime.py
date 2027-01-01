"""The tests of the signature functions find each fault, and do not blame a correct module."""

from __future__ import annotations

import ctypes
import hashlib
from collections.abc import Callable, Iterator
from types import SimpleNamespace
from typing import Any

import pytest

from pkcs11_check import classification
from pkcs11_check.raw import recipes
from pkcs11_check.raw.rv import CkrAssertionError
from pkcs11_check.raw.types_std import (
    CK_MECHANISM_PTR,
    CKA_SIGN,
    CKF_MESSAGE_SIGN,
    CKF_MESSAGE_VERIFY,
    CKF_MULTI_MESSAGE,
    CKF_VERIFY,
    CKM_ML_DSA,
    CKM_SHA256_HMAC,
    CKM_SHA256_RSA_PKCS,
    CKM_SHA512_RSA_PKCS,
    CKR_ARGUMENTS_BAD,
    CKR_BUFFER_TOO_SMALL,
    CKR_FUNCTION_NOT_SUPPORTED,
    CKR_KEY_FUNCTION_NOT_PERMITTED,
    CKR_KEY_HANDLE_INVALID,
    CKR_MECHANISM_INVALID,
    CKR_OK,
    CKR_OPERATION_ACTIVE,
    CKR_OPERATION_CANCEL_FAILED,
    CKR_OPERATION_NOT_INITIALIZED,
    CKR_SIGNATURE_INVALID,
    CKR_SIGNATURE_LEN_RANGE,
)
from pkcs11_check.testcases import (
    _message_operation,
    _signature_schemes,
    _unjudged_refusal,
    _verify_signature_operation,
)
from pkcs11_check.testcases import test_signature_families as families
from pkcs11_check.testcases._signature_schemes import FAMILIES, MESSAGES, SigningKey

_SIZE = {"RSA_PKCS": 256, "RSA_PSS": 256, "ML_DSA": 3309, "SLH_DSA": 17088, "HMAC": 32}
#: The handle of a key without CKA_SIGN and CKA_VERIFY.
_FORBIDDEN = 2
_NO_OPERATION = CKR_OPERATION_NOT_INITIALIZED


def _signature(mechanism: int, data: bytes, size: int) -> bytes:
    return hashlib.shake_128(mechanism.to_bytes(8, "big") + data).digest(size)


def _size(mechanism: int) -> int:
    family = next(name for name, each in FAMILIES.items() if mechanism in [s[0] for s in each])
    return _SIZE.get(family, 64)


def _bytes(data: Any, length: int) -> bytes:
    return ctypes.string_at(data, length) if data is not None and length else b""


class _Operation:
    def __init__(self, mechanism: int, signature: bytes = b"") -> None:
        self.mechanism, self.signature = mechanism, signature
        self.data: bytes | None = None
        self.messages = 0


class _Token:
    """Signs with every mechanism, one operation of each kind at a time. ``faults`` are names."""

    def __init__(self, *faults: str) -> None:
        self.faults = faults
        self.refuse: dict[str, tuple[set[int], int]] = {}
        self.active: dict[str, _Operation] = {}
        self.old: dict[str, _Operation] = {}
        self.calls: list[str] = []
        self.missing: set[str] = set()
        self.gone: set[int] = set()

    def available_function_names(self) -> set[str]:
        return {name for name in dir(self) if name.startswith("C_")} - self.missing

    # -- helpers

    def _init(
        self, function: str, kind: str, mechanism: Any, key: int, signature: bytes = b""
    ) -> int:
        self.calls.append(function)
        code = int(ctypes.cast(mechanism, CK_MECHANISM_PTR).contents.mechanism)
        refused, answer = self.refuse.get(function, (set(), 0))
        if code in refused:
            return answer
        if key == _FORBIDDEN and "permany" not in self.faults:
            return int(CKR_KEY_FUNCTION_NOT_PERMITTED)
        if key in self.gone and "gonekey" not in self.faults:
            return int(CKR_KEY_HANDLE_INVALID)
        if kind in self.active and not {"restarts", "startsagain"} & {*self.faults}:
            return int(CKR_OPERATION_ACTIVE)
        self.active[kind] = _Operation(code, signature)
        return int(CKR_OK)

    def _made(self, operation: _Operation, data: bytes, *, changed: bool = False) -> bytes:
        text = data[:-1] + b"!" if changed else data
        return _signature(operation.mechanism, text, _size(operation.mechanism))

    def _put(self, signature: bytes, out: Any, length: Any, *, checks: bool = True) -> int:
        room, length._obj.value = length._obj.value, len(signature)
        if room < len(signature) and checks:
            return int(CKR_BUFFER_TOO_SMALL)
        ctypes.memmove(out, signature, len(signature))
        return int(CKR_OK)

    def _judge(self, operation: _Operation, data: bytes, given: bytes, *, takes_all: bool) -> int:
        right = self._made(operation, data)
        if takes_all or given == right:
            return int(CKR_OK)
        return int(CKR_SIGNATURE_INVALID if len(given) == len(right) else CKR_SIGNATURE_LEN_RANGE)

    # -- the classic functions, which are right

    def C_SignInit(self, _session: int, mechanism: Any, key: int) -> int:  # noqa: N802
        return self._init("C_SignInit", "one", mechanism, key)

    def C_Sign(self, _s: int, data: Any, size: int, out: Any, length: Any) -> int:  # noqa: N802
        self.calls.append("C_Sign")
        operation = self.active.pop("one")
        return self._put(self._made(operation, _bytes(data, size)), out, length)

    def C_VerifyInit(self, _session: int, mechanism: Any, key: int) -> int:  # noqa: N802
        return self._init("C_VerifyInit", "one", mechanism, key)

    def C_Verify(self, _s: int, data: Any, size: int, given: Any, length: int) -> int:  # noqa: N802
        operation = self.active.pop("one")
        return self._judge(operation, _bytes(data, size), _bytes(given, length), takes_all=False)

    # -- messages

    def _message(self, kind: str) -> _Operation | None:
        if kind not in self.active and "afterfinal" in self.faults:
            return self.old.get(kind)
        return self.active.get(kind)

    def C_MessageSignInit(self, _session: int, mechanism: Any, key: int) -> int:  # noqa: N802
        return self._init("C_MessageSignInit", "sign", mechanism, key)

    def C_SignMessage(  # noqa: N802
        self, _s: int, _p: Any, _pl: int, data: Any, size: int, out: Any, length: Any
    ) -> int:
        if "refuses" in self.faults:
            return int(CKR_FUNCTION_NOT_SUPPORTED)
        operation = self._message("sign")
        if operation is None or ("onemsg" in self.faults and operation.messages):
            return int(CKR_OPERATION_NOT_INITIALIZED)
        changed = "wrong" in self.faults or ("second" in self.faults and operation.messages > 0)
        signature = self._made(operation, _bytes(data, size), changed=changed)
        rv = self._put(signature, out, length, checks="smallok" not in self.faults)
        operation.messages += rv == CKR_OK
        if rv != CKR_OK and "smallends" in self.faults:
            del self.active["sign"]
        return rv

    def _part(self, operation: _Operation, data: Any, size: int) -> int:
        """Add a part to the message. One without data is an error, which ends the message."""
        if operation.data is None:
            return int(CKR_ARGUMENTS_BAD if "othercode" in self.faults else _NO_OPERATION)
        if data is None and size and "takesnothing" not in self.faults:
            if "goeson" not in self.faults:
                operation.data = None
            return int(CKR_ARGUMENTS_BAD)
        operation.data += _bytes(data, size)
        return int(CKR_OK)

    def C_SignMessageBegin(self, _session: int, _p: Any, _pl: int) -> int:  # noqa: N802
        if "onemsg" in self.faults and self.active["sign"].messages:
            return int(CKR_OPERATION_NOT_INITIALIZED)
        self.active["sign"].data = b""
        return int(CKR_OK)

    def C_SignMessageNext(  # noqa: N802
        self, _s: int, _p: Any, _pl: int, data: Any, size: int, out: Any, length: Any
    ) -> int:
        operation = self.active["sign"]
        if (rv := self._part(operation, data, size)) != CKR_OK or length is None:
            return rv
        whole = operation.data or b""
        needed = _size(operation.mechanism)
        if length._obj.value < needed and "smallok" not in self.faults:
            if "smallcounts" not in self.faults:
                operation.data = whole[: len(whole) - size]
            length._obj.value = needed
            return int(CKR_BUFFER_TOO_SMALL)
        operation.data = None
        operation.messages += 1
        return self._put(self._made(operation, whole, changed="wrong" in self.faults), out, length)

    def C_MessageSignFinal(self, _session: int) -> int:  # noqa: N802
        if "sign" not in self.active:
            return int(CKR_OPERATION_NOT_INITIALIZED)
        self.old["sign"] = self.active.pop("sign")
        return int(CKR_OK)

    def C_MessageVerifyInit(self, _session: int, mechanism: Any, key: int) -> int:  # noqa: N802
        return self._init("C_MessageVerifyInit", "verify", mechanism, key)

    def C_VerifyMessage(  # noqa: N802
        self, _s: int, _p: Any, _pl: int, data: Any, size: int, given: Any, length: int
    ) -> int:
        operation = self._message("verify")
        if operation is None:
            return int(CKR_OPERATION_NOT_INITIALIZED)
        rv = self._judge(
            operation, _bytes(data, size), _bytes(given, length), takes_all="vm" in self.faults
        )
        if rv != CKR_OK and "vmends" in self.faults:
            del self.active["verify"]
        return rv

    def C_VerifyMessageBegin(self, _session: int, _p: Any, _pl: int) -> int:  # noqa: N802
        self.active["verify"].data = b""
        return int(CKR_OK)

    def C_VerifyMessageNext(  # noqa: N802
        self, _s: int, _p: Any, _pl: int, data: Any, size: int, given: Any, length: int
    ) -> int:
        operation = self.active["verify"]
        if (rv := self._part(operation, data, size)) != CKR_OK or given is None:
            return rv
        whole = operation.data or b""
        operation.data = None
        return self._judge(operation, whole, _bytes(given, length), takes_all="vn" in self.faults)

    def C_MessageVerifyFinal(self, _session: int) -> int:  # noqa: N802
        if "verify" not in self.active:
            return int(CKR_OPERATION_NOT_INITIALIZED)
        self.old["verify"] = self.active.pop("verify")
        return int(CKR_OK)

    def C_DestroyObject(self, _session: int, handle: int) -> int:  # noqa: N802
        self.gone.add(handle)
        return int(CKR_OK)

    def C_SessionCancel(self, _session: int, flags: int) -> int:  # noqa: N802
        if "cannotcancel" in self.faults:
            return int(CKR_OPERATION_CANCEL_FAILED)
        for flag, kind in (
            (CKF_MESSAGE_SIGN, "sign"),
            (CKF_MESSAGE_VERIFY, "verify"),
            (CKF_VERIFY, "vs"),
        ):
            if flags & flag and not ("cmsg" in self.faults and kind != "vs"):
                self.active.pop(kind, None)
        return int(CKR_OK)

    # -- the signature first

    def C_VerifySignatureInit(  # noqa: N802
        self, _session: int, mechanism: Any, key: int, given: Any, length: int
    ) -> int:
        if mechanism is None:
            if "vsnull" in self.faults:
                return int(CKR_ARGUMENTS_BAD)
            if "vsnullok" not in self.faults:
                self.active.pop("vs", None)
            return int(CKR_OK)
        code = int(ctypes.cast(mechanism, CK_MECHANISM_PTR).contents.mechanism)
        if "initlen" in self.faults and length != _size(code):
            return int(CKR_SIGNATURE_LEN_RANGE)
        if "vsall" in self.faults:  # reads a whole signature, whatever the caller declared
            length = max(length, _size(code))
        return self._init("C_VerifySignatureInit", "vs", mechanism, key, _bytes(given, length))

    def _verdict(self, data: bytes, fault: str) -> int:
        operation = self.active["vs"] if "vsstays" in self.faults else self.active.pop("vs")
        rv = self._judge(operation, data, operation.signature, takes_all=fault in self.faults)
        ignores = rv == CKR_SIGNATURE_LEN_RANGE and "vslen" in self.faults
        return int(CKR_OK) if ignores else rv

    def C_VerifySignature(self, _session: int, data: Any, size: int) -> int:  # noqa: N802
        if "vs" not in self.active:
            return int(CKR_OPERATION_NOT_INITIALIZED)
        return self._verdict(_bytes(data, size), "vso")

    def C_VerifySignatureUpdate(self, _session: int, data: Any, size: int) -> int:  # noqa: N802
        operation = self.active["vs"]
        operation.data = (operation.data or b"") + _bytes(data, size)
        return int(CKR_OK)

    def C_VerifySignatureFinal(self, _session: int) -> int:  # noqa: N802
        if "vs" not in self.active:
            return int(CKR_OPERATION_NOT_INITIALIZED)
        return self._verdict(self.active["vs"].data or b"", "vsf")


@pytest.fixture(autouse=True)
def _fresh(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    def forget() -> None:
        classification.clear()
        _message_operation._ended.clear()
        _verify_signature_operation._ended.clear()
        recipes.consume_session_reopen_request()

    def make(_rs: Any, _family: str, scheme: _signature_schemes.Scheme) -> SigningKey:
        size = _size(scheme.mechanism)
        return SigningKey(
            1, 1, size, lambda s, data, given: given == _signature(s.mechanism, data, size)
        )

    monkeypatch.setattr(_signature_schemes, "_make_key", make)
    monkeypatch.setattr(
        _signature_schemes,
        "_pair_that_must_not_sign",
        lambda _rs, _family: SigningKey(_FORBIDDEN, _FORBIDDEN, 64, lambda *_args: None),
    )
    forget()
    yield
    forget()


def _signer(token: _Token, lists: Callable[[int, int], bool] | None = None) -> Any:
    lists = lists or (lambda _mechanism, _flag: True)
    rs = SimpleNamespace(
        raw=token, sh=1, has_mechanism=lambda _name: True, has_mechanism_flag=lists
    )
    return _signature_schemes.Signer().use(rs, lambda: 1)


def _run(test: Callable[..., None], token: _Token, *args: str, **kwargs: Any) -> list[Any]:
    """The records of the test: reason, function and outcome. Its own end has one too."""
    classification.clear()
    try:
        test(_signer(token, **kwargs), *args)
    except (pytest.fail.Exception, pytest.xfail.Exception):
        assert classification.get_records()
    return [(each.reason, each.operation, each.outcome) for each in classification.get_records()]


_MESSAGES = families.TestMessageSignatures()
_LIFE = families.TestMessageOperationLife()
_PERMISSION = families.TestKeyWithoutPermission()
_FIRST = families.TestVerifySignature()
_PARTS = [name for name in FAMILIES if name != "SLH_DSA"]

_BY_FAMILY = [
    (_MESSAGES.test_each_message_gets_its_own_signature, list(FAMILIES)),
    (_MESSAGES.test_each_message_in_parts_gets_its_own_signature, list(FAMILIES)),
    (_MESSAGES.test_verify_message_refuses_other_data, list(FAMILIES)),
    (_MESSAGES.test_verify_message_in_parts_refuses_another_part, _PARTS),
    (_FIRST.test_other_data_is_refused, list(FAMILIES)),
    (_FIRST.test_another_part_is_refused, list(FAMILIES)),
]
_ONCE: list[tuple[Callable[..., None], tuple[str, ...]]] = [
    (_LIFE.test_no_message_after_final, ("sign",)),
    (_LIFE.test_no_message_after_final, ("verify",)),
    (_LIFE.test_a_small_buffer_keeps_the_operation, ()),
    (_LIFE.test_session_cancel_ends_the_operation, ("sign",)),
    (_LIFE.test_session_cancel_ends_the_operation, ("verify",)),
    (_FIRST.test_wrong_length_is_refused, ()),
    (_FIRST.test_a_null_mechanism_cancels, ()),
    (_FIRST.test_a_verdict_ends_the_operation, ()),
    (_FIRST.test_a_key_that_is_gone_is_refused, ()),
    (_FIRST.test_a_second_start_is_refused, ()),
    (_LIFE.test_second_start, ("sign",)),
    (_LIFE.test_second_start, ("verify",)),
    (_LIFE.test_a_small_buffer_keeps_the_message_in_parts, ()),
    (_LIFE.test_an_error_ends_the_message, ("sign",)),
    (_LIFE.test_an_error_ends_the_message, ("verify",)),
]
_FORBIDS: list[tuple[Callable[..., None], str]] = [
    (_PERMISSION.test_message_sign_init_refuses_it, "C_MessageSignInit"),
    (_PERMISSION.test_message_verify_init_refuses_it, "C_MessageVerifyInit"),
    (_PERMISSION.test_verify_signature_init_refuses_it, "C_VerifySignatureInit"),
]
_EVERY = [(test, (name,)) for test, names in _BY_FAMILY for name in names] + _ONCE


def _id(value: Any) -> str:
    return value.__name__ if callable(value) else "-".join(value)


@pytest.mark.parametrize("faults", [(), ("initlen",), ("cannotcancel",)], ids=str)
@pytest.mark.parametrize(("test", "args"), _EVERY, ids=_id)
def test_a_correct_module_passes(
    test: Callable[..., None], args: tuple[str, ...], faults: tuple[str, ...]
) -> None:
    token = _Token(*faults)
    assert _run(test, token, *args) == []
    assert not token.active


_FORGERY = ("accepted_invalid", "fail")
_BROKEN = ("wrong_result", "fail")
_LIFECYCLE = ("self_contradiction", "fail")


#: fault -> the test of `_BY_FAMILY` that finds it, the function that it names, the verdict
_FAULTS = [
    ("wrong", 0, "C_SignMessage", _BROKEN),
    ("wrong", 1, "C_SignMessageNext", _BROKEN),
    ("second", 0, "C_SignMessage", _BROKEN),
    ("onemsg", 0, "C_SignMessage", _LIFECYCLE),
    ("vm", 2, "C_VerifyMessage", _FORGERY),
    ("vmends", 2, "C_VerifyMessage", _LIFECYCLE),
    ("vn", 3, "C_VerifyMessageNext", _FORGERY),
    ("vso", 4, "C_VerifySignature", _FORGERY),
    ("vsf", 5, "C_VerifySignatureFinal", _FORGERY),
]


@pytest.mark.parametrize(("case", "function"), [(0, "C_SignMessage"), (1, "C_SignMessageNext")])
def test_a_refused_message_does_not_hide_a_wrong_signature_before_it(
    case: int, function: str
) -> None:
    found = _run(_BY_FAMILY[case][0], _Token("wrong", "onemsg"), "ECDSA")
    assert found == [("wrong_result", function, "fail")]


def test_a_module_that_reads_past_a_short_signature_is_found() -> None:
    records = _run(_FIRST.test_wrong_length_is_refused, _Token("vsall"))
    assert ("accepted_invalid", "C_VerifySignature", "fail") in records


@pytest.mark.parametrize(
    ("fault", "case", "function", "verdict", "family"),
    [(*each, family) for each in _FAULTS for family in _BY_FAMILY[each[1]][1]],
)
def test_a_fault_is_found_for_every_family(
    fault: str, case: int, function: str, verdict: tuple[str, str], family: str
) -> None:
    found = _run(_BY_FAMILY[case][0], _Token(fault), family)
    assert found == [(verdict[0], function, verdict[1])]
    records = classification.get_records()
    if verdict is not _LIFECYCLE:
        assert (records[0].kind, records[0].severity) == ("crypto", "CRITICAL")


@pytest.mark.parametrize(
    ("fault", "case", "function", "verdict"),
    [
        ("afterfinal", 0, "C_SignMessage", _FORGERY),
        ("afterfinal", 1, "C_VerifyMessage", _FORGERY),
        ("smallok", 2, "C_SignMessage", _LIFECYCLE),
        ("smallends", 2, "C_SignMessage", _LIFECYCLE),
        ("cmsg", 3, "C_SessionCancel", _LIFECYCLE),
        ("cmsg", 4, "C_SessionCancel", _LIFECYCLE),
        ("vslen", 5, "C_VerifySignature", _FORGERY),
        ("vsnull", 6, "C_VerifySignatureInit", ("nonspec_reject", "xfail")),
        ("vsnullok", 6, "C_VerifySignatureInit", _LIFECYCLE),
        ("vsstays", 7, "C_VerifySignature", _LIFECYCLE),
        ("gonekey", 8, "C_VerifySignatureInit", _FORGERY),
        ("restarts", 9, "C_VerifySignatureInit", ("honest_deviation", "xfail")),
    ],
)
def test_a_fault_in_the_life_of_an_operation_is_found(
    fault: str, case: int, function: str, verdict: tuple[str, str]
) -> None:
    test, args = _ONCE[case]
    assert _run(test, _Token(fault), *args) == [(verdict[0], function, verdict[1])]


def test_a_module_that_signs_no_message_at_all_is_not_blamed_for_the_buffer() -> None:
    found = _run(_LIFE.test_a_small_buffer_keeps_the_operation, _Token("refuses"))
    assert found == [("not_operational", "C_SignMessage", "xfail")]
    found = _run(_LIFE.test_a_small_buffer_keeps_the_operation, _Token("onemsg"))
    assert found == [("self_contradiction", "C_SignMessage", "fail")]
    assert "nothing ended it" in (classification.get_records()[0].summary or "")


def test_an_operation_that_stays_is_reported_and_does_not_block_the_next_question() -> None:
    """The next start is sent again, so that a forgery is found on such a module too."""
    found = _run(_FIRST.test_other_data_is_refused, _Token("vsstays", "vso"), "ML_DSA")
    assert found == [
        ("self_contradiction", "C_VerifySignature", "fail"),
        ("accepted_invalid", "C_VerifySignature", "fail"),
    ]


@pytest.mark.parametrize(
    ("function", "test"),
    [("C_MessageSignInit", _BY_FAMILY[0][0]), ("C_VerifySignatureInit", _BY_FAMILY[4][0])],
)
def test_a_refused_mechanism_leads_to_the_next_one(
    function: str, test: Callable[..., None]
) -> None:
    """The refusal is recorded, and the forgery with the next mechanism is still found."""
    first = {int(CKM_SHA256_RSA_PKCS)}
    refused = [("not_operational", function, "xfail")]
    token = _Token()
    token.refuse[function] = (first, int(CKR_MECHANISM_INVALID))
    assert _run(test, token, "RSA_PKCS") == refused
    assert token.calls.count(function) >= 2

    token = _Token("wrong", "vso")
    token.refuse[function] = (first, int(CKR_MECHANISM_INVALID))
    assert [each[2] for each in _run(test, token, "RSA_PKCS")] == ["xfail", "fail"]

    # No other one is left: the common rule judges the refusal.
    token = _Token()
    token.refuse[function] = ({int(CKM_ML_DSA)}, int(CKR_MECHANISM_INVALID))
    with pytest.raises(CkrAssertionError) as caught:
        test(_signer(token), "ML_DSA")
    verdict = _unjudged_refusal.judge(caught.value, lambda _mechanism: True)
    assert verdict is not None
    assert verdict[0] == "xfail"


def test_a_function_that_does_nothing_costs_one_key() -> None:
    token = _Token()
    every = {scheme.mechanism for schemes in FAMILIES.values() for scheme in schemes}
    token.refuse["C_VerifySignatureInit"] = (every, int(CKR_FUNCTION_NOT_SUPPORTED))
    signer = _signer(token)
    for family in FAMILIES:
        with pytest.raises(CkrAssertionError) as caught:
            _FIRST.test_other_data_is_refused(signer, family)
        assert caught.value.rv == CKR_FUNCTION_NOT_SUPPORTED
    assert token.calls.count("C_Sign") == 1


def test_a_token_without_the_mechanisms_is_told_so() -> None:
    token = _Token()
    only_hmac = _signer(token, lambda mechanism, _flag: mechanism == CKM_SHA256_HMAC)
    _MESSAGES.test_each_message_gets_its_own_signature(only_hmac, "HMAC")
    calls = list(token.calls)
    with pytest.raises(pytest.skip.Exception, match=r"with CKF_MESSAGE_SIGN: CKM_ECDSA_SHA256"):
        _MESSAGES.test_each_message_gets_its_own_signature(only_hmac, "ECDSA")
    assert token.calls == calls


def test_mechanisms_for_whole_messages_are_not_asked_for_parts() -> None:
    """A mechanism that takes a digest has no parts."""
    token = _Token()
    raw_only = FAMILIES["ECDSA"][-1].mechanism
    digest = _signer(token, lambda mechanism, _flag: mechanism == raw_only)
    with pytest.raises(pytest.skip.Exception, match="only as a whole"):
        _MESSAGES.test_each_message_in_parts_gets_its_own_signature(digest, "ECDSA")
    with pytest.raises(pytest.skip.Exception, match="only as a whole"):
        _FIRST.test_another_part_is_refused(digest, "ECDSA")
    assert token.calls == []


@pytest.mark.parametrize("name", ["sign", "verify"])
def test_without_the_flag_for_parts_the_module_is_asked(name: str) -> None:
    """A module that only forgot CKF_MULTI_MESSAGE gets the test, another one a skip."""
    test = {
        "sign": _MESSAGES.test_each_message_in_parts_gets_its_own_signature,
        "verify": _MESSAGES.test_verify_message_in_parts_refuses_another_part,
    }[name]

    def lists(_mechanism: int, flag: int) -> bool:
        return flag != CKF_MULTI_MESSAGE

    assert _run(test, _Token(), "HMAC", lists=lists) == []
    faulty = _run(test, _Token("wrong", "vn"), "HMAC", lists=lists)
    assert [each[2] for each in faulty] == ["fail"]
    token = _Token()
    for begin in ("C_SignMessageBegin", "C_VerifyMessageBegin"):
        setattr(token, begin, lambda *_args: int(CKR_FUNCTION_NOT_SUPPORTED))
    with pytest.raises(pytest.skip.Exception, match="CKF_MULTI_MESSAGE"):
        test(_signer(token, lists), "HMAC")
    assert not token.active


def test_a_promised_function_that_is_missing_is_an_expected_failure() -> None:
    token = _Token()
    token.missing = {"C_SignMessage"}
    found = _run(_MESSAGES.test_each_message_gets_its_own_signature, token, "HMAC")
    assert found == [("not_operational", "C_SignMessage", "xfail")]
    assert token.calls == []


def test_c_verify_judges_where_this_host_cannot(monkeypatch: pytest.MonkeyPatch) -> None:
    unknown = SigningKey(1, 1, 3309, _signature_schemes._host_cannot_tell)
    monkeypatch.setattr(_signature_schemes, "_make_key", lambda *_args: unknown)
    test = _MESSAGES.test_each_message_gets_its_own_signature
    token = _Token()
    assert _run(test, token, "ML_DSA") == []
    assert token.calls.count("C_VerifyInit") == len(MESSAGES)
    assert _run(test, _Token("wrong"), "ML_DSA") == [("wrong_result", "C_SignMessage", "fail")]
    with pytest.raises(pytest.skip.Exception, match="nobody can check the signature"):
        test(_signer(_Token(), lambda _mechanism, flag: flag != CKF_VERIFY), "ML_DSA")


def test_a_wrong_signature_of_c_sign_does_not_speak_against_the_verify_functions(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    broken = SigningKey(1, 1, 256, lambda *_args: False)
    monkeypatch.setattr(_signature_schemes, "_make_key", lambda *_args: broken)
    found = _run(_FIRST.test_other_data_is_refused, _Token(), "RSA_PKCS")
    assert found == [("wrong_result", "C_Sign", "fail")]


def test_keys_and_signatures_are_made_once_for_a_session(monkeypatch: pytest.MonkeyPatch) -> None:
    made: list[int] = []

    def make(_rs: Any, _family: str, scheme: _signature_schemes.Scheme) -> SigningKey:
        made.append(scheme.mechanism)
        return SigningKey(1, 1, _size(scheme.mechanism), lambda *_args: True)

    monkeypatch.setattr(_signature_schemes, "_make_key", make)
    token, session = _Token(), [1]
    signer = _signer(token)
    signer.use(signer.rs, lambda: session[0])
    schemes = FAMILIES["RSA_PKCS"][0], FAMILIES["RSA_PSS"][0]
    for scheme in (*schemes, *schemes):
        signer.signature(scheme, MESSAGES[0])
    assert made == [CKM_SHA256_RSA_PKCS]  # one RSA key for both families
    assert token.calls.count("C_Sign") == 2
    session[0] = 2  # the session was closed and opened again
    signer.signature(schemes[0], MESSAGES[0])
    assert made == [CKM_SHA256_RSA_PKCS] * 2
    assert token.calls.count("C_Sign") == 3


def test_a_refused_key_is_asked_for_once(monkeypatch: pytest.MonkeyPatch) -> None:
    refusal = CkrAssertionError("no", int(CKR_MECHANISM_INVALID), "C_GenerateKeyPair")
    refusal.wanted_ok = True
    asked: list[int] = []

    def refuse(_rs: Any, _family: str, scheme: _signature_schemes.Scheme) -> SigningKey:
        asked.append(scheme.mechanism)
        raise refusal

    monkeypatch.setattr(_signature_schemes, "_make_key", refuse)
    signer = _signer(_Token())
    with pytest.raises(CkrAssertionError):
        _MESSAGES.test_each_message_gets_its_own_signature(signer, "RSA_PKCS")
    with pytest.raises(pytest.skip.Exception, match="an earlier test of this file"):
        _MESSAGES.test_verify_message_refuses_other_data(signer, "RSA_PSS")
    assert asked == [CKM_SHA256_RSA_PKCS]
    assert CKM_SHA512_RSA_PKCS not in asked


@pytest.mark.parametrize("family", ["RSA", "ECDSA"])
@pytest.mark.parametrize(("test", "function"), _FORBIDS)
def test_a_key_for_another_use_must_be_refused(
    monkeypatch: pytest.MonkeyPatch, test: Callable[..., None], function: str, family: str
) -> None:
    token = _Token()
    assert _run(test, token, family) == []
    assert token.calls == [function]

    monkeypatch.setattr(families, "fail_if_made_differently", lambda *_args: None)
    token = _Token("permany")
    assert _run(test, token, family) == [("self_contradiction", function, "fail")]
    assert classification.get_records()[0].kind == "policy"
    assert not token.active

    # A mechanism that is not offered there says nothing about the key.
    every = {scheme.mechanism for schemes in FAMILIES.values() for scheme in schemes}
    token = _Token()
    token.refuse[function] = (every, int(CKR_MECHANISM_INVALID))
    with pytest.raises(pytest.skip.Exception, match=f"{function} takes no {family} mechanism"):
        test(_signer(token), family)


def test_the_generation_is_blamed_for_a_key_that_is_not_as_asked(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    asked: list[tuple[Any, ...]] = []

    def made_differently(*args: Any) -> None:
        asked.append(args[1:])
        classification.fail_as("self_contradiction", kind="policy", operation="C_GenerateKeyPair")

    monkeypatch.setattr(families, "fail_if_made_differently", made_differently)
    found = _run(_PERMISSION.test_message_sign_init_refuses_it, _Token("permany"), "RSA")
    assert found == [("self_contradiction", "C_GenerateKeyPair", "fail")]
    assert asked == [(_FORBIDDEN, int(CKA_SIGN), False, "C_GenerateKeyPair")]


_DEVIATION = ("honest_deviation", "xfail")


@pytest.mark.parametrize(
    ("fault", "test", "args", "function", "verdict"),
    [
        ("startsagain", _LIFE.test_second_start, ("sign",), "C_MessageSignInit", _DEVIATION),
        ("startsagain", _LIFE.test_second_start, ("verify",), "C_MessageVerifyInit", _DEVIATION),
        *(
            (fault, _LIFE.test_an_error_ends_the_message, (direction,), function, verdict)
            for direction, function in (
                ("sign", "C_SignMessageNext"),
                ("verify", "C_VerifyMessageNext"),
            )
            for fault, verdict in (
                ("goeson", _LIFECYCLE),
                ("othercode", ("nonspec_reject", "xfail")),
            )
        ),
        *(
            (
                fault,
                _LIFE.test_a_small_buffer_keeps_the_message_in_parts,
                (),
                "C_SignMessageNext",
                verdict,
            )
            for fault, verdict in (("smallok", _LIFECYCLE), ("smallcounts", _BROKEN))
        ),
    ],
)
def test_a_fault_in_a_message_in_parts_is_found(
    fault: str,
    test: Callable[..., None],
    args: tuple[str, ...],
    function: str,
    verdict: tuple[str, str],
) -> None:
    token = _Token(fault)
    assert _run(test, token, *args) == [(verdict[0], function, verdict[1])]
    assert not token.active


@pytest.mark.parametrize("direction", ["sign", "verify"])
def test_a_part_without_data_that_is_taken_is_no_error(direction: str) -> None:
    with pytest.raises(pytest.skip.Exception, match="no error ended the message"):
        _LIFE.test_an_error_ends_the_message(_signer(_Token("takesnothing")), direction)
