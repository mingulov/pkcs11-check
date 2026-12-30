"""The tests of SM3 and SM4, with a right token and with wrong ones."""

from __future__ import annotations

from collections.abc import Callable, Iterator
from typing import Any

import pytest

from pkcs11_check import classification as C  # noqa: N812
from pkcs11_check.raw.extensions import clear_extensions, register_extension
from pkcs11_check.raw.rv import CkrAssertionError, ever_accepted
from pkcs11_check.testcases import test_sm3_sm4 as subject
from pkcs11_check.testcases.wycheproof import test_wycheproof_sm as published
from tests._sm_token import NUMBERS, SmToken, sm3

NO_SKIP_OR_XFAIL = True


@pytest.fixture(autouse=True)
def _numbers_of_the_user() -> Iterator[None]:
    C.clear()
    before = set(ever_accepted)
    register_extension(namespace="cli", mechanisms={each: name for name, each in NUMBERS.items()})
    yield
    clear_extensions()
    ever_accepted.clear()
    ever_accepted.update(before)
    C.clear()


def _end(run: Callable[[], None]) -> str:
    try:
        run()
    except pytest.skip.Exception as exc:
        return f"skipped: {exc}"
    except pytest.xfail.Exception:
        return "xfailed"
    except (pytest.fail.Exception, CkrAssertionError):
        return "failed"
    return "passed"


#: Rows in the form of Wycheproof. The first of each kind is an example of RFC 8998.
_KEY, _NONCE = "0123456789abcdeffedcba9876543210", "00001234567800000000abcd"
_AAD, _TEXT = (
    "feedfacedeadbeeffeedfacedeadbeefabaddad2",
    "".join(2 * each * 8 for each in ("a", "b", "c", "d", "e", "f", "e", "a")),
)
_GCM = {
    **{"tcId": 1, "key": _KEY, "iv": _NONCE, "aad": _AAD, "msg": _TEXT, "result": "valid"},
    "ct": "17f399f08c67d5ee19d0dc9969c4bb7d5fd46fd3756489069157b282bb200735"
    "d82710ca5c22f0ccfa7cbf93d496ac15a56834cbcf98c397b4024a2691233b8d",
    "tag": "83de3541e4c2b58177e065a9bf7b62ec",
}
_CCM = {
    **_GCM,
    "ct": "48af93501fa62adbcd414cce6034d895dda1bf8f132f042098661572e7483094"
    "fd12e518ce062c98acee28d95df4416bed31a2f04476c18bb40c84a74b97dc5b",
    "tag": "16842d4fa186f56ab33256971fa110f4",
}
_MAC = {
    **{"tcId": 1, "result": "valid", "msg": ""},
    "key": "1e225cafb90339bba1b24076d4206c3e79c355805d851682bc818baa4f5a7779",
    "tag": "f9938b1b2515117f25dcd636c9a6a0e7f00bccaf5347e0e0df435cfca736cfc1",
}


def _changed(row: dict[str, Any]) -> dict[str, Any]:
    first = f"{int(row['tag'][0], 16) ^ 1:x}"
    return {**row, "tag": first + row["tag"][1:], "result": "invalid"}


_RUNS: dict[str, Callable[[Any], None]] = {
    **{
        f"hash {at}{' in parts' if parts else ''}": lambda rs, row=row, parts=parts: (
            subject.test_sm3(rs, *row, parts)
        )
        for at, row in enumerate(subject.SM3_ANSWERS)
        for parts in (False, True)
    },
    **{
        f"{name} {'encrypt' if encrypts else 'decrypt'}": lambda rs, name=name, encrypts=encrypts: (
            subject.test_sm4(rs, name, encrypts)
        )
        for name in subject.SM4_ANSWERS
        for encrypts in (True, False)
    },
    "new keys": subject.test_sm4_key_of_the_module,
    "MAC": lambda rs: published.test_sm3_hmac(rs, 32, _MAC),
    "short MAC": lambda rs: published.test_sm3_hmac(rs, 16, {**_MAC, "tag": _MAC["tag"][:32]}),
    "changed MAC": lambda rs: published.test_sm3_hmac(rs, 32, _changed(_MAC)),
    "GCM": lambda rs: published.test_sm4_gcm(rs, 16, _GCM),
    "changed GCM": lambda rs: published.test_sm4_gcm(rs, 16, _changed(_GCM)),
    "CCM": lambda rs: published.test_sm4_ccm(rs, 16, _CCM),
    "changed CCM": lambda rs: published.test_sm4_ccm(rs, 16, _changed(_CCM)),
}


@pytest.mark.parametrize("name", _RUNS)
def test_a_right_module_passes(name: str) -> None:
    token = SmToken()
    assert _end(lambda: _RUNS[name](token)) == "passed"
    assert not token.objects  # no key is left


@pytest.mark.parametrize(
    ("bug", "name", "wanted"),
    [
        ("wrong_hash", "hash 0", "failed"),
        ("wrong_hash", "hash 6 in parts", "failed"),
        ("device_error", "hash 0", "xfailed"),
        ("does_not_encrypt", "ECB encrypt", "failed"),
        ("does_not_encrypt", "CTR encrypt", "failed"),
        ("does_not_encrypt", "new keys", "failed"),
        ("does_not_encrypt", "GCM", "failed"),
        ("wrong_text", "CBC decrypt", "failed"),
        ("wrong_text", "CCM", "failed"),
        ("same_key", "new keys", "failed"),
        ("every_mac_is_right", "changed MAC", "failed"),
        ("no_mac_is_right", "MAC", "failed"),
        ("every_tag_is_right", "changed GCM", "failed"),
        ("every_tag_is_right", "changed CCM", "failed"),
        ("wants_a_length", "ECB encrypt", "passed"),
        ("no_key_type", "ECB encrypt", "skipped: The number of the key type of SM4 is not known"),
    ],
)
def test_a_fault_is_told(bug: str, name: str, wanted: str) -> None:
    assert _end(lambda: _RUNS[name](SmToken(bug))) == wanted


def test_the_skip_says_what_is_missing() -> None:
    assert _end(lambda: _RUNS["GCM"](SmToken(lacks=("SM4_GCM",)))) == (
        "skipped: CKM_SM4_GCM not supported"
    )
    assert _end(lambda: _RUNS["GCM"](SmToken(lacks=("SM4_KEY_GEN",)))) == (
        "skipped: CKM_SM4_KEY_GEN not supported"
    )
    clear_extensions()
    for name in ("hash 0", "ECB encrypt", "MAC", "GCM"):
        assert "no code point known to pkcs11-check" in _end(lambda: _RUNS[name](SmToken()))


def test_the_answers_are_those_of_another_implementation() -> None:
    for message, answer in subject.SM3_ANSWERS:
        assert sm3(message).hex() == answer
