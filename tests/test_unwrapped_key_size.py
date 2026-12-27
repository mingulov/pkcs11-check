"""Unwrapped bytes that are no key of the type in the template must not become a key."""

from __future__ import annotations

from collections.abc import Iterator
from types import SimpleNamespace
from typing import Any

import pytest
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.hazmat.primitives.keywrap import aes_key_unwrap, aes_key_unwrap_with_padding

from pkcs11_check import classification
from pkcs11_check.raw import types_std as ck
from pkcs11_check.testcases.security import test_unwrapped_key_size as subject
from tests._scripted_objects import ObjectStore, parse, session

_SIZES = {int(ck.CKK_AES): (16, 24, 32), int(ck.CKK_DES): (8,)}
_RSA = rsa.generate_private_key(65537, 2048)
type Case = tuple[int, int, int, int | None]
_CASES: list[Case] = [case.values for case in subject.CASES]


class _Unwrapper(ObjectStore):
    """Checks the size of what it unwraps, unless a fault says otherwise."""

    def __init__(self, fault: str = "", answer: int = int(ck.CKR_WRAPPED_KEY_LEN_RANGE)) -> None:
        super().__init__(fault)
        self.answer = answer
        self.unwrapped: list[int] = []

    def C_UnwrapKey(  # noqa: N802
        self,
        _sh: int,
        mechanism: Any,
        key: int,
        data: Any,
        size: int,
        template: Any,
        count: int,
        out: Any,
    ) -> int:
        blob, asked = bytes(data[:size]), parse(template, count)
        kek = self.objects[key].get(int(ck.CKA_VALUE), b"")
        kind = int(mechanism._obj.mechanism)
        if self.fault == "no_unwrap":
            return int(ck.CKR_FUNCTION_NOT_SUPPORTED)
        if kind == ck.CKM_RSA_PKCS:
            value = _RSA.decrypt(blob, padding.PKCS1v15())
        elif kind == ck.CKM_AES_KEY_WRAP_KWP:
            value = aes_key_unwrap_with_padding(kek, blob)
        else:
            value = aes_key_unwrap(kek, blob)
        self.unwrapped.append(len(value))
        key_type = int.from_bytes(asked[int(ck.CKA_KEY_TYPE)], "little")
        wanted = int.from_bytes(asked.get(int(ck.CKA_VALUE_LEN), b""), "little") or len(value)
        if len(value) not in _SIZES[key_type] or wanted != len(value):
            if self.fault == "cuts":
                value = value[: min(wanted, _SIZES[key_type][-1])]
            elif self.fault != "takes_all":
                return self.answer
        return self.add({**asked, int(ck.CKA_VALUE): value}, out, "C_UnwrapKey")


@pytest.fixture(autouse=True)
def _rsa_pair(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    classification.clear()

    def pair(rs: Any, *_args: Any, **_kwargs: Any) -> tuple[int, int]:
        rs.raw.objects.update({7: {}, 8: {}})
        return 7, 8

    monkeypatch.setattr(subject, "gen_rsa_keypair_or_xfail", pair)
    monkeypatch.setattr(
        subject, "read_rsa_public_key_or_xfail", lambda *_a, **_k: _RSA.public_key()
    )
    yield
    classification.clear()


def _run(module: _Unwrapper, case: Case, *absent: str) -> None:
    rs = session(module)
    rs.has_mechanism = lambda name: name not in absent
    rs.has_mechanism_flag = lambda *_a: True
    config = SimpleNamespace(key_inject="auto", slot=0)
    subject.test_unwrapped_bytes_that_are_no_key_of_that_type(rs, config, *case)


@pytest.mark.parametrize("case", _CASES, ids=str)
def test_a_module_that_checks_the_size_passes(case: Case) -> None:
    module = _Unwrapper()
    _run(module, case)
    assert module.unwrapped == [case[2], 16]
    assert classification.get_records() == []
    assert not {h for h in module.objects if h not in (7, 8)}


@pytest.mark.parametrize("case", _CASES, ids=str)
def test_a_module_that_takes_everything_fails(case: Case) -> None:
    module = _Unwrapper("takes_all")
    with pytest.raises(pytest.fail.Exception, match=f"{case[2]} bytes"):
        _run(module, case)
    assert classification.get_records()[-1].reason == "accepted_invalid"
    assert not {h for h in module.objects if h not in (7, 8)}


@pytest.mark.parametrize("case", _CASES, ids=str)
def test_a_module_that_cuts_the_value_fails(case: Case) -> None:
    """AES key wrap drops up to 7 bytes of padding and nothing else drops any."""
    if case[2] < min(_SIZES[case[1]]):
        pytest.skip("too short to be cut")
    with pytest.raises(pytest.fail.Exception):
        _run(_Unwrapper("cuts"), case)


def test_another_code_about_the_wrapped_key_is_right() -> None:
    _run(_Unwrapper(answer=int(ck.CKR_WRAPPED_KEY_INVALID)), _CASES[0])
    assert classification.get_records() == []


def test_an_error_of_the_module_is_no_proof() -> None:
    with pytest.raises(pytest.xfail.Exception):
        _run(_Unwrapper(answer=int(ck.CKR_DEVICE_ERROR)), _CASES[0])


def test_a_refusal_proves_nothing_if_the_right_size_is_refused_too() -> None:
    with pytest.raises((pytest.xfail.Exception, pytest.skip.Exception)):
        _run(_Unwrapper("no_unwrap"), _CASES[0])


def test_no_des_no_test() -> None:
    des = next(case for case in _CASES if case[1] == ck.CKK_DES)
    with pytest.raises(pytest.skip.Exception, match="DES"):
        _run(_Unwrapper(), des, "DES_ECB", "DES_CBC", "DES_KEY_GEN")


def test_every_case_contradicts_itself() -> None:
    assert _CASES
    for _mechanism, key_type, size, value_len in _CASES:
        assert size not in _SIZES[int(key_type)] or value_len not in (None, size)


def test_a_length_that_contradicts_the_value_is_told() -> None:
    case = next(case for case in _CASES if case[3] is not None)
    with pytest.raises(pytest.fail.Exception, match=f"CKA_VALUE_LEN {case[3]}"):
        _run(_Unwrapper("takes_all"), case)
