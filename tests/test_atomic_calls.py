"""The tests of the atomic functions of the PKCS #11 3.3 draft, with good and wrong tokens."""

from __future__ import annotations

from collections.abc import Callable, Iterator
from typing import Any

import pytest

from pkcs11_check import classification as C  # noqa: N812
from pkcs11_check import compliance
from pkcs11_check.raw import metadata_std
from pkcs11_check.raw.api import OPTIONAL_ATOMIC_EXPORTS
from pkcs11_check.raw.recipes import OutputLengthOverrunError
from pkcs11_check.raw.rv import ever_accepted
from pkcs11_check.raw.types_std import (
    CKF_DECRYPT,
    CKF_ENCRYPT,
    CKF_SIGN,
    CKF_VERIFY,
    CKM_AES_CBC,
    CKM_SHA256_HMAC,
)
from pkcs11_check.testcases import test_atomic_functions as atomic
from tests._atomic_token import AtomicToken


@pytest.fixture(autouse=True)
def _clean() -> Iterator[None]:
    C.clear()
    before = set(ever_accepted)
    yield
    ever_accepted.clear()
    ever_accepted.update(before)
    C.clear()


_Run = Callable[[Any], None]


def _with(test: Callable[..., None], *more: Any) -> _Run:
    return lambda rs: test(rs, *more)


_RUNS: dict[str, _Run] = {
    "digest": _with(atomic.test_digest, 1000),
    "digest of nothing": _with(atomic.test_digest, 0),
    "digest in place": atomic.test_digest_over_its_input,
    "mac": _with(atomic.test_mac, 1000),
    "mac of nothing": _with(atomic.test_mac, 0),
    "check": atomic.test_check_of_a_mac,
    "signature": atomic.test_signature,
    "recover": atomic.test_signature_with_its_data,
    "encrypt": atomic.test_encryption,
    "decrypt": atomic.test_decryption,
    "encrypt gcm": atomic.test_encryption_with_a_tag,
    "decrypt gcm": atomic.test_decryption_with_a_tag,
    "small buffer": _with(atomic.test_nothing_is_left_behind, 8),
    "afterwards": _with(atomic.test_nothing_is_left_behind, 64),
    "running digest": atomic.test_a_running_digest_goes_on,
    **{
        f"right to {use}": _with(
            atomic.test_key_without_the_right, f"C_{use.title()}Atomic", mechanism, flag, use
        )
        for use, mechanism, flag in (
            ("sign", CKM_SHA256_HMAC, CKF_SIGN),
            ("verify", CKM_SHA256_HMAC, CKF_VERIFY),
            ("encrypt", CKM_AES_CBC, CKF_ENCRYPT),
            ("decrypt", CKM_AES_CBC, CKF_DECRYPT),
        )
    },
    **{f"search {room}": _with(atomic.test_search, room) for room in (10, 3, 2)},
}


@pytest.mark.parametrize("name", _RUNS)
def test_a_good_module_has_no_finding(name: str) -> None:
    token = AtomicToken()
    _RUNS[name](token)
    assert C.get_records() == []
    assert not token.objects


@pytest.mark.parametrize(
    "bug, name", (("digest_waits", "running digest"), ("search_needs_room", "search 2"))
)
def test_what_the_draft_leaves_open_is_no_finding(bug: str, name: str) -> None:
    _RUNS[name](AtomicToken(bug))
    assert C.get_records() == []


_FAIL, _XFAIL = pytest.fail.Exception, pytest.xfail.Exception


@pytest.mark.parametrize(
    "bug, name, outcome, text",
    (
        ("digest_clears_first", "digest in place", _FAIL, "output over the input"),
        ("digest_uses_the_running_one", "running digest", _FAIL, "the end of a digest after"),
        ("signs_other_data", "mac", _FAIL, "1000 bytes"),
        ("signs_other_data", "signature", _FAIL, "calls the signature invalid"),
        ("signs_other_data", "recover", _FAIL, "the data in the signature"),
        ("refuses_all", "mac", _XFAIL, "not operational"),
        ("refuses_each_mac", "check", _FAIL, "a genuine MAC"),
        ("ignores_the_first_byte", "check", _FAIL, "a changed MAC is accepted"),
        ("invalid_other_code", "check", _XFAIL, "a changed MAC"),
        ("ignores_the_data_beside", "encrypt gcm", _FAIL, "the tag"),
        ("ignores_the_data_beside", "decrypt gcm", _FAIL, "a genuine message"),
        ("writes_no_tag", "encrypt gcm", _FAIL, "the tag"),
        ("opens_anything", "decrypt gcm", _FAIL, "a changed tag is accepted"),
        ("too_small_is_ok", "small buffer", OutputLengthOverrunError, "claiming 32 output bytes"),
        ("names_no_length", "small buffer", _FAIL, "0 bytes are named and 32 are needed"),
        ("leaves_an_operation", "afterwards", _XFAIL, "C_Sign after C_SignAtomic"),
        ("waits_after_a_small_buffer", "small buffer", _XFAIL, "C_Sign after C_SignAtomic"),
        *(
            ("no_rights", f"right to {use}", _XFAIL, "a key without CKA_")
            for use in ("sign", "verify", "encrypt", "decrypt")
        ),
        ("finds_all", "search 10", _FAIL, "4 found, and 3 of them fit"),
        ("finds_one_twice", "search 3", _FAIL, "3 found, and 2 of them fit"),
        ("leaves_a_search", "search 10", _XFAIL, "a search after an atomic one"),
    ),
)
def test_a_difference_is_found(bug: str, name: str, outcome: Any, text: str) -> None:
    token = AtomicToken(bug)
    with pytest.raises(outcome, match=text):
        _RUNS[name](token)
    assert not token.objects


def test_the_end_of_a_running_digest_is_only_told() -> None:
    """The draft has no sentence about a digest that already runs."""
    compliance.clear_notes()
    _RUNS["running digest"](AtomicToken("digest_ends_the_running_one"))
    [told] = compliance.get_notes()
    compliance.clear_notes()
    assert told.description == "CKM_SHA256: C_DigestAtomic ends a running digest"


def test_the_functions_are_found_by_name_only() -> None:
    """They have no place in a function list, because the draft may still move them."""
    assert set(OPTIONAL_ATOMIC_EXPORTS) <= metadata_std.FUNCTION_SIGNATURES.keys()
    assert not set(OPTIONAL_ATOMIC_EXPORTS) & metadata_std.FUNCTION_INDICES.keys()
