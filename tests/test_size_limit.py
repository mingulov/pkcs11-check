"""A refusal for the length is excused only if the same request with little data works."""

from __future__ import annotations

import hashlib
import hmac
from collections.abc import Callable, Iterator
from types import SimpleNamespace
from typing import Any

import pytest
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

from pkcs11_check import classification as C  # noqa: N812 - existing classification convention
from pkcs11_check.compliance import clear_notes, get_notes
from pkcs11_check.raw import rv
from pkcs11_check.raw import types_std as ck
from pkcs11_check.raw.rv import CkrAssertionError
from pkcs11_check.testcases import (
    _size_limit,
    test_async_sessions,
    test_blake2,
    test_buffers,
    test_digest,
    test_eddsa,
    test_fuzz,
    test_multipart,
    test_multipart_streaming,
    test_resource,
    test_rng,
)
from pkcs11_check.testcases._size_limit import large_request, random_data
from pkcs11_check.testcases.ckr import test_ckr_spec_compliance
from pkcs11_check.testcases.digest import test_sha3
from tests.test_vendor_code_sites import gives, replace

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


@pytest.mark.parametrize("ends", [pytest.skip, pytest.xfail])
def test_a_control_that_ends_the_test_is_no_proof(ends: Callable[[str], Any]) -> None:
    def send(size: int) -> None:
        if size < 100:
            ends("the control did not work")
        rv.expect_rv(TOO_LONG, ck.CKR_OK, operation="C_Sign")

    with pytest.raises(CkrAssertionError, match="CKR_DATA_LEN_RANGE"):
        large_request(send, 100, "C_Sign")


@pytest.mark.parametrize("function", ["C_Digest", "C_GenerateRandom"])
def test_a_wrong_answer_to_the_small_request_is_not_lost(function: str) -> None:
    def check(answer: int, size: int) -> None:
        asked.append(size)
        assert answer == size + (size < 100), "a wrong answer"

    asked: list[int] = []
    module = _Module(64, function=function)
    with pytest.raises(AssertionError, match="a wrong answer"):
        large_request(module.send, 100, function, check=check)
    assert asked == [16]
    asked.clear()
    assert large_request(_Module(200, function=function).send, 100, function, check=check) == 100
    assert asked == [100]


@pytest.mark.parametrize("code", [0x1234, FAILED, int(ck.CKR_DEVICE_ERROR)])
def test_an_error_in_the_small_request_is_not_lost(code: int) -> None:
    """No refusal: it says more about the module than the answer about the length."""

    def send(size: int) -> None:
        rv.expect_rv(TOO_LONG if size == 100 else code, ck.CKR_OK, operation="C_Sign")

    with pytest.raises(CkrAssertionError) as raised:
        large_request(send, 100, "C_Sign")
    assert raised.value.rv == code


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


class _Least(_Module):
    """Takes at least ``most`` bytes in one call."""

    def send(self, size: int) -> int:
        self.sizes.append(size)
        code = OK if size >= self.most else self.code
        rv.expect_rv(code, ck.CKR_OK, operation=self.function)
        return size


def test_c_generate_random_may_have_a_lower_limit_too() -> None:
    module = _Least(8, BAD, "C_GenerateRandom")
    assert _ask(module, 1024, None) == 1024  # more than that was taken before: no contradiction
    with pytest.raises(pytest.xfail.Exception, match="refused 1 byte .*accepts 32 bytes"):
        _ask(module, 1, None)
    assert module.sizes == [1024, 1, 32, 1]
    assert _records() == [("not_operational", "LOW")]


@pytest.mark.parametrize(
    ("least", "code", "function"),
    [
        (64, BAD, "C_GenerateRandom"),  # refuses 32 bytes as well
        (8, FAILED, "C_GenerateRandom"),  # says nothing about the length
        (8, int(ck.CKR_DEVICE_MEMORY), "C_GenerateRandom"),  # one byte is never too much
        (8, int(ck.CKR_HOST_MEMORY), "C_GenerateRandom"),
        (8, TOO_LONG, "C_Digest"),  # a hash of one byte is no question of taste
    ],
)
def test_any_other_refusal_of_few_bytes_keeps_its_verdict(
    least: int, code: int, function: str
) -> None:
    with pytest.raises(CkrAssertionError):
        _ask(_Least(least, code, function), 1, None)


def test_few_bytes_that_are_refused_only_once_show_no_limit() -> None:
    class Once(_Module):
        def send(self, size: int) -> int:
            self.sizes.append(size)
            code = self.code if len(self.sizes) == 1 else OK
            rv.expect_rv(code, ck.CKR_OK, operation=self.function)
            return size

    with pytest.raises(CkrAssertionError):
        _ask(Once(1, BAD, "C_GenerateRandom"), 1, None)


def test_few_bytes_that_were_given_before_must_come_again() -> None:
    module = _Least(1, BAD, "C_GenerateRandom")
    _ask(module, 1, None)
    module.most = 8
    with pytest.raises(pytest.fail.Exception, match="refused 1 bytes? .*after it accepted"):
        _ask(module, 1, None)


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


# --- tests that send some hundred bytes or more


class _Cipher:
    """Changes nothing, and takes at most ``most`` bytes, in one direction or in both."""

    name, mechanism = "a cipher", ck.CKM_AES_ECB

    def __init__(self, most: int, *functions: str) -> None:
        self.modules = {
            name: _Module(most if name in functions else 1 << 30, function=name)
            for name in ("C_Encrypt", "C_Decrypt")
        }

    def encrypt(self, _rs: Any, _key: int, data: bytes) -> bytes:
        return data[: self.modules["C_Encrypt"].send(len(data))]

    def decrypt(self, _rs: Any, _key: int, data: bytes) -> bytes:
        return data[: self.modules["C_Decrypt"].send(len(data))]


def _run(monkeypatch: pytest.MonkeyPatch, name: str, module: Any) -> None:
    cipher = gives((module, 1))
    signed = gives((1, 2))
    replace(monkeypatch, test_buffers, _gen_aes_buffer_key=cipher, destroy_quietly=gives(None))
    replace(
        monkeypatch,
        test_multipart,
        _aes_key_for_multipart_smoke=cipher,
        destroy_quietly=gives(None),
    )

    def sign(_raw: Any, _sh: int, _key: int, _mech: int, data: bytes, **_kwargs: Any) -> bytes:
        module.send(len(data))
        return bytes(114 if name == "Ed448" else 64)

    def digest(_raw: Any, _sh: int, _mech: int, data: bytes) -> bytes:
        return bytes(module.send(len(data)))

    monkeypatch.setattr(test_eddsa, "sign_single", sign)
    monkeypatch.setattr(test_resource, "digest_single", digest)
    rs: Any = SimpleNamespace(raw=None, sh=1, has_mechanism=gives(True))
    {
        "100 blocks": lambda: test_buffers.TestEncryptBufferSizes().test_100_blocks(rs),
        "sizes": lambda: test_multipart.TestMultiPartEncrypt().test_encrypt_various_block_sizes(rs),
        "Ed25519": lambda: test_eddsa.TestEdDSASignVerify().test_signature_length(rs, signed()),
        "Ed448": lambda: test_eddsa.TestEd448().test_signature_length(rs, signed()),
        "digests": lambda: test_resource.TestMemoryLeaks().test_digest_cycle_no_leak(rs),
    }[name]()


@pytest.mark.parametrize("function", ["C_Encrypt", "C_Decrypt"])
@pytest.mark.parametrize("name", ["100 blocks", "sizes"])
def test_a_cipher_with_a_limit_is_an_expected_failure(
    monkeypatch: pytest.MonkeyPatch, name: str, function: str
) -> None:
    with pytest.raises(pytest.xfail.Exception, match=f"{function} .* refused 1.* but accepts"):
        _run(monkeypatch, name, _Cipher(512, function))
    assert _records() == [("not_operational", "LOW")]


@pytest.mark.parametrize("name", ["Ed25519", "Ed448"])
def test_a_signature_with_a_limit_is_an_expected_failure(
    monkeypatch: pytest.MonkeyPatch, name: str
) -> None:
    with pytest.raises(pytest.xfail.Exception, match="C_Sign .* refused 1000 bytes"):
        _run(monkeypatch, name, _Module(512, function="C_Sign"))
    assert _records() == [("not_operational", "LOW")]


def test_the_search_for_a_leak_needs_little_data(monkeypatch: pytest.MonkeyPatch) -> None:
    module = _Module(512)
    _run(monkeypatch, "digests", module)
    assert len(module.sizes) > 10


@pytest.mark.parametrize("name", ["100 blocks", "sizes", "Ed25519", "Ed448"])
def test_these_tests_send_no_more_to_a_module_without_a_limit(
    monkeypatch: pytest.MonkeyPatch, name: str
) -> None:
    whole = {"100 blocks": [1600], "sizes": [16 << n for n in (0, 1, 2, 3, 4, 6)]}
    module: Any = _Module(1 << 30) if name.startswith("Ed") else _Cipher(1 << 30)
    _run(monkeypatch, name, module)
    sent = module.sizes if name.startswith("Ed") else module.modules["C_Decrypt"].sizes
    assert sent == whole.get(name, [0, 1, 1000])


@pytest.mark.parametrize("name", ["100 blocks", "sizes", "Ed25519", "Ed448"])
def test_a_refusal_for_another_reason_is_still_a_failure(
    monkeypatch: pytest.MonkeyPatch, name: str
) -> None:
    module: Any = _Module(512, FAILED, "C_Sign") if name.startswith("Ed") else _Cipher(512)
    if isinstance(module, _Cipher):
        module.modules["C_Encrypt"] = _Module(512, FAILED, "C_Encrypt")
    with pytest.raises((CkrAssertionError, pytest.xfail.Exception)) as ended:
        _run(monkeypatch, name, module)
    assert "accepts" not in str(ended.value)


def test_asynchronous_operations_need_little_data() -> None:
    first, second = test_async_sessions._data(1), test_async_sessions._data(2)
    assert first != second
    assert len(first) == len(second) <= 256
    assert len(first) % 16 == 0


def _wrong_for_little_data(name: str, monkeypatch: pytest.MonkeyPatch, right: bool) -> None:
    """Run the test ``name`` with a module that takes 512 bytes and digests or signs them."""
    module = _Module(512, function="C_Sign" if name == "HMAC" else "C_Digest")
    if name == "AES":
        module.function = "C_Encrypt"

    def answer(data: bytes, compute: Callable[[bytes], bytes]) -> bytes:
        module.send(len(data))
        return compute(data) if right else bytes(len(compute(data)))

    def digest(_raw: Any, _sh: int, mechanism: int, data: bytes) -> bytes:
        return answer(data, _HASHES[int(mechanism)])

    def sign(_raw: Any, _sh: int, _key: int, _mech: int, data: bytes) -> bytes:
        return answer(data, lambda each: hmac.digest(bytes(range(32)), each, "sha256"))

    def encrypt(_raw: Any, _sh: int, _key: int, _mech: int, data: bytes) -> bytes:
        ecb = Cipher(algorithms.AES(bytes(range(32))), modes.ECB()).encryptor()  # nosec B305
        return answer(data, ecb.update)

    for file in (test_digest, test_blake2, test_sha3, test_multipart_streaming):
        monkeypatch.setattr(file, "digest_single", digest)
    monkeypatch.setattr(test_ckr_spec_compliance, "digest_single", digest)
    monkeypatch.setattr(test_fuzz, "digest_single", digest)
    replace(
        monkeypatch,
        test_multipart_streaming,
        sign_single=sign,
        encrypt_single=encrypt,
        destroy_quietly=gives(None),
        _import_aes_key=gives((1, bytes(range(32)))),
        _import_hmac_key=gives((1, bytes(range(32)))),
    )
    rs: Any = SimpleNamespace(raw=None, sh=1, has_mechanism=gives(True))
    streamed = test_multipart_streaming.TestMultipartDigest()
    sha3 = next(each for each in test_sha3._SHA3_KATS if each[0] == "SHA3_256")
    {
        "SHA-256": lambda: test_digest.TestDigestProperties().test_digest_large_data(rs),
        "streamed SHA-256": lambda: streamed.test_sha256_large_data_crossverify(rs, 1024),
        "streamed SHA-512": lambda: streamed.test_sha512_1mb_crossverify(rs),
        "BLAKE2": lambda: test_blake2.TestBlake2bProperties().test_large_data(rs),
        "SHA-3": lambda: test_sha3.TestSHA3Digest().test_sha3_large(rs, *sha3),
        "compliance": lambda: (
            test_ckr_spec_compliance.TestCKRMultipartCompliance().test_sha256_multipart_digest(rs)
        ),
        "AES": lambda: (
            test_multipart_streaming.TestMultipartEncrypt().test_aes_ecb_crossverify_large(rs, 4096)
        ),
        "HMAC": lambda: (
            test_multipart_streaming.TestMultipartSign().test_hmac_large_data_crossverify(rs)
        ),
    }[name]()


_HASHES: dict[int, Callable[[bytes], bytes]] = {
    int(ck.CKM_SHA256): lambda data: hashlib.sha256(data).digest(),
    int(ck.CKM_SHA512): lambda data: hashlib.sha512(data).digest(),
    int(ck.CKM_SHA3_256): lambda data: hashlib.sha3_256(data).digest(),
    int(ck.CKM_BLAKE2B_256): lambda data: hashlib.blake2b(data, digest_size=32).digest(),
}
_KNOWN_ANSWERS = pytest.mark.parametrize(
    "name",
    ["SHA-256", "streamed SHA-256", "streamed SHA-512", "BLAKE2", "SHA-3"]
    + ["compliance", "AES", "HMAC"],
)


@_KNOWN_ANSWERS
def test_a_known_answer_test_also_judges_the_little_data(
    monkeypatch: pytest.MonkeyPatch, name: str
) -> None:
    with pytest.raises(pytest.xfail.Exception, match="but accepts"):
        _wrong_for_little_data(name, monkeypatch, right=True)
    C.clear()
    with pytest.raises((AssertionError, pytest.fail.Exception)) as raised:
        _wrong_for_little_data(name, monkeypatch, right=False)
    assert not isinstance(raised.value, CkrAssertionError)
    assert "not_operational" not in {record.reason for record in C.get_records()}
