"""A refusal for the length is excused only if the same request with little data works."""

from __future__ import annotations

from collections.abc import Callable, Iterator
from types import SimpleNamespace
from typing import Any

import pytest

from pkcs11_check import classification as C  # noqa: N812 - existing classification convention
from pkcs11_check.compliance import clear_notes, get_notes
from pkcs11_check.raw import rv
from pkcs11_check.raw import types_std as ck
from pkcs11_check.raw.rv import CkrAssertionError
from pkcs11_check.testcases import _size_limit, test_rng
from pkcs11_check.testcases._size_limit import large_request, random_data

OK, TOO_LONG = int(ck.CKR_OK), int(ck.CKR_DATA_LEN_RANGE)
BAD, FAILED = int(ck.CKR_ARGUMENTS_BAD), int(ck.CKR_FUNCTION_FAILED)
MEMORY = int(ck.CKR_DEVICE_MEMORY)
SHA256 = ck.CKM_SHA256


@pytest.fixture(autouse=True)
def _fresh() -> Iterator[None]:
    def forget() -> None:
        C.clear()
        clear_notes()
        rv.ever_accepted.clear()
        rv.last_call.seen = None
        _size_limit.reset_accepted_lengths()

    forget()
    yield
    forget()


class _Module:
    """Takes at most ``most`` bytes in one call and refuses more with ``code``."""

    def __init__(self, most: int, code: int = TOO_LONG, function: str = "C_Digest") -> None:
        self.most, self.code, self.function = most, code, function
        self.sizes: list[int] = []

    def send(self, size: int) -> int:
        self.sizes.append(size)
        code = OK if size <= self.most else self.code
        rv.expect_rv(code, ck.CKR_OK, operation=self.function)
        return size


def _ask(module: _Module, size: int, mechanism: int | None = SHA256) -> int:
    return large_request(module.send, size, module.function, mechanism=mechanism)


def _records() -> list[tuple[str, str | None]]:
    return [(record.reason, record.severity) for record in C.get_records()]


def test_a_module_without_a_limit_gets_no_additional_call() -> None:
    module = _Module(1 << 20)
    assert _ask(module, 65536) == 65536
    assert module.sizes == [65536] and not C.get_records()


@pytest.mark.parametrize(
    "code",
    [
        TOO_LONG,
        int(ck.CKR_ENCRYPTED_DATA_LEN_RANGE),
        MEMORY,
        int(ck.CKR_HOST_MEMORY),
        int(ck.CKR_TOKEN_RESOURCE_EXCEEDED),
    ],
)
def test_a_limit_is_an_expected_failure_with_both_sizes(code: int) -> None:
    module = _Module(2000, code)
    with pytest.raises(pytest.xfail.Exception) as raised:
        _ask(module, 65536)
    text = str(raised.value)
    assert "C_Digest (CKM_SHA256) refused 65536 bytes" in text and "accepts 16 bytes" in text
    assert rv.ckr_name(code) in text
    assert _records() == [("not_operational", "LOW")]
    assert module.sizes == [65536, 16]


def test_the_largest_known_size_is_named() -> None:
    module = _Module(2000)
    _ask(module, 1024)
    with pytest.raises(pytest.xfail.Exception, match="refused 4096 bytes.*accepts 1024 bytes"):
        _ask(module, 4096)


@pytest.mark.parametrize("most", [0, 15])
def test_without_a_request_that_works_the_refusal_keeps_its_verdict(most: int) -> None:
    with pytest.raises(CkrAssertionError, match="CKR_DATA_LEN_RANGE") as raised:
        _ask(_Module(most), 65536)
    assert raised.value.rv == TOO_LONG and not C.get_records()


@pytest.mark.parametrize("ends", [pytest.skip, pytest.xfail, pytest.fail])
def test_a_control_that_ends_the_test_is_no_proof(ends: Callable[[str], Any]) -> None:
    def send(size: int) -> None:
        if size < 100:
            ends("the control did not work")
        rv.expect_rv(TOO_LONG, ck.CKR_OK, operation="C_Sign")

    with pytest.raises(CkrAssertionError, match="CKR_DATA_LEN_RANGE"):
        large_request(send, 100, "C_Sign")


@pytest.mark.parametrize(
    ("code", "function"),
    [
        (BAD, "C_Digest"),
        (FAILED, "C_Digest"),
        (FAILED, "C_GenerateRandom"),
        (int(ck.CKR_DEVICE_ERROR), "C_Digest"),
        (0x80000105, "C_Digest"),
        (0x1234, "C_GenerateRandom"),
    ],
)
def test_other_codes_are_not_about_the_length(code: int, function: str) -> None:
    module = _Module(2000, code, function)
    with pytest.raises(CkrAssertionError):
        _ask(module, 4096)
    assert module.sizes == [4096] and not C.get_records()


def test_another_function_is_not_excused() -> None:
    module = _Module(2000, function="C_DigestInit")
    with pytest.raises(CkrAssertionError):
        large_request(module.send, 4096, "C_Digest", mechanism=SHA256)
    assert not C.get_records()


@pytest.mark.parametrize("accepted", [65536, 1 << 20])
def test_a_size_that_was_accepted_before_is_a_contradiction(accepted: int) -> None:
    module = _Module(1 << 20)
    _ask(module, accepted)
    module.most = 2000
    with pytest.raises(pytest.fail.Exception, match=f"after it accepted {accepted} bytes"):
        _ask(module, 65536)
    assert _records()[0][0] == "self_contradiction"


@pytest.mark.parametrize(
    "code", [MEMORY, int(ck.CKR_HOST_MEMORY), int(ck.CKR_TOKEN_RESOURCE_EXCEEDED)]
)
def test_a_token_may_run_out_of_memory_later(code: int) -> None:
    module = _Module(1 << 20, code)
    _ask(module, 1 << 20)
    module.most = 2000
    with pytest.raises(pytest.xfail.Exception) as raised:
        _ask(module, 65536)
    text = str(raised.value)
    assert "accepts 16 bytes; it accepted 1048576 bytes earlier in this run" in text
    assert _records() == [("not_operational", "LOW")]


def test_another_mechanism_may_have_another_limit() -> None:
    module = _Module(1 << 20)
    _ask(module, 65536)
    module.most = 2000
    with pytest.raises(pytest.xfail.Exception):
        _ask(module, 65536, ck.CKM_SHA512)


def test_the_run_compares_equal_sizes_of_different_files(monkeypatch: pytest.MonkeyPatch) -> None:
    noted: list[tuple[str, object]] = []
    monkeypatch.setattr(
        rv, "note_request", lambda field, *kinds: noted.extend((field, kind) for kind in kinds)
    )
    module = _Module(1 << 20)
    _ask(module, 65536)
    (accepted,) = [kind for field, kind in noted if field == rv.ACCEPTED]
    rv.ever_accepted.clear()  # the next file runs in a new process
    _size_limit.reset_accepted_lengths()
    module.most = 2000
    with pytest.raises(pytest.xfail.Exception):
        _ask(module, 65536)
    assert (rv.ASSUMED_NEW, accepted) in noted


def test_a_limit_of_c_generate_random_may_be_bad_arguments() -> None:
    with pytest.raises(pytest.xfail.Exception, match="C_GenerateRandom refused 4096 bytes"):
        _ask(_Module(2000, BAD, "C_GenerateRandom"), 4096, None)


# --- Statistical tests need data, not one large call -----------------------------------------


def _generator(most: int, code: int) -> tuple[Any, list[int]]:
    sizes: list[int] = []

    def generate(_session: int, out: Any, size: int) -> int:
        sizes.append(int(size))
        if size > most:
            return code
        for at in range(size):
            out[at] = (at * 167 + len(sizes) * 31) % 256
        return OK

    return SimpleNamespace(raw=SimpleNamespace(C_GenerateRandom=generate), sh=1), sizes


def test_random_data_comes_in_one_call_or_in_blocks() -> None:
    rs, sizes = _generator(1 << 20, BAD)
    assert len(random_data(rs, 1024)) == 1024 and sizes == [1024] and not get_notes()
    rs, sizes = _generator(1000, BAD)
    _size_limit.reset_accepted_lengths()
    rv.ever_accepted.clear()
    data = random_data(rs, 1100)
    assert len(data) == 1100 and sizes == [1100, 256, 256, 256, 256, 76]
    (noted,) = get_notes()
    assert "1100 bytes" in noted.description and "blocks of 256" in noted.description


@pytest.mark.parametrize(("most", "code"), [(1000, FAILED), (100, BAD)])
def test_random_data_that_does_not_come_is_a_failure(most: int, code: int) -> None:
    rs, _ = _generator(most, code)
    with pytest.raises(CkrAssertionError) as raised:
        random_data(rs, 1024)
    assert raised.value.rv == code


def test_random_data_refused_after_it_was_given_is_a_contradiction() -> None:
    random_data(_generator(1 << 20, BAD)[0], 10240)
    with pytest.raises(pytest.fail.Exception, match="after it accepted 10240 bytes"):
        random_data(_generator(1000, BAD)[0], 1024 * 5)


@pytest.mark.parametrize("name", ["test_bit_frequency", "test_byte_distribution"])
def test_a_biased_generator_with_a_limit_still_fails(name: str) -> None:
    rs, _ = _generator(1000, BAD)
    rs.raw.C_GenerateRandom = lambda _session, _out, size: OK if size <= 1000 else BAD  # zeros
    with pytest.raises(AssertionError):
        getattr(test_rng.TestRNGStatistical(), name)(rs)
