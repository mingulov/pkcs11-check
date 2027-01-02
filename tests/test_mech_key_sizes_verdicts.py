# ruff: noqa: N802 - the functions of a module
"""The key sizes of C_GetMechanismInfo against real use: what is a finding, and what is not."""

from __future__ import annotations

from collections.abc import Iterator
from typing import Any

import pytest

from pkcs11_check import classification
from pkcs11_check.raw import types_std as ck
from pkcs11_check.raw.rv import CkrAssertionError
from pkcs11_check.testcases import test_mech_key_sizes as sizes
from pkcs11_check.testcases.mechanism_catalog import MechEntry
from pkcs11_check.testcases.mechanism_registry import MECHANISM_REGISTRY
from tests._scripted_objects import ObjectStore, parse, session, ulong

_RANGE, _GENERAL = int(ck.CKR_KEY_SIZE_RANGE), int(ck.CKR_GENERAL_ERROR)


class _Module(ObjectStore):
    """Works with keys of ``works`` bytes. ``start`` and ``then`` are its answers to others."""

    def __init__(self, works: range | set[int], start: int = _RANGE, then: int = 0) -> None:
        super().__init__()
        self.works, self.start, self.then = works, start, then
        self.smallest_import = 1
        self.smallest_pair = 0
        self.pairs = 0
        self.fits = True

    def C_CreateObject(self, sh: int, template: Any, count: int, out: Any) -> int:
        made = parse(template, count)
        if modulus := made.get(int(ck.CKA_MODULUS)):
            return self.add({int(ck.CKA_MODULUS_BITS): ulong(8 * len(modulus))}, out, "import")
        if len(made[int(ck.CKA_VALUE)]) < self.smallest_import:
            return int(ck.CKR_ATTRIBUTE_VALUE_INVALID)
        return super().C_CreateObject(sh, template, count, out)

    def C_GenerateKeyPair(self, _sh: int, _mechanism: Any, *rest: Any) -> int:
        public, count, _private, _count, *handles = rest
        self.pairs += 1
        bits = int.from_bytes(parse(public, count)[int(ck.CKA_MODULUS_BITS)], "little")
        if bits < self.smallest_pair:
            return int(ck.CKR_ATTRIBUTE_VALUE_INVALID)
        for handle in handles:
            self.add({int(ck.CKA_MODULUS_BITS): ulong(bits)}, handle, "C_GenerateKeyPair")
        return 0

    def C_SignInit(self, _sh: int, _mechanism: Any, key: int) -> int:
        made = self.objects[key]
        bits = made.get(int(ck.CKA_MODULUS_BITS))
        value = made.get(int(ck.CKA_VALUE), b"")
        size = int.from_bytes(bits, "little") // 8 if bits else len(value)
        self.fits = size in self.works
        return 0 if self.fits else self.start

    def C_Sign(self, _sh: int, _data: Any, _length: int, _out: Any, size: Any) -> int:
        size._obj.value = 16
        return 0 if self.fits else self.then

    C_EncryptInit, C_Encrypt = C_SignInit, C_Sign


def _entry(mechanism: int, name: str, low: int, high: int) -> MechEntry:
    return MechEntry(int(mechanism), name, 0, low, high, MECHANISM_REGISTRY[int(mechanism)])


_XCBC = (int(ck.CKM_AES_XCBC_MAC), "AES_XCBC_MAC")
_HMAC = (int(ck.CKM_SHA256_HMAC), "SHA256_HMAC")
_RSA = (int(ck.CKM_SHA512_RSA_PKCS), "SHA512_RSA_PKCS")
_POLY = (int(ck.CKM_POLY1305), "POLY1305")
_DES3 = (int(ck.CKM_DES3_CMAC), "DES3_CMAC")


@pytest.fixture(autouse=True)
def _clean() -> Iterator[None]:
    classification.clear()
    yield
    classification.clear()


def _offered(module: _Module, entry: MechEntry) -> None:
    sizes.TestKeySizes().test_sign_with_the_offered_key_sizes(session(module), entry, sizes._Keys())


def _others(module: _Module, entry: MechEntry) -> None:
    sizes.TestKeySizes().test_sign_refuses_other_key_sizes(session(module), entry, sizes._Keys())


@pytest.mark.parametrize(
    ("mechanism", "low", "high", "works"),
    [(_XCBC, 16, 32, {16, 24, 32}), (_XCBC, 128, 256, {16, 24, 32}), (_HMAC, 14, 512, range(513))],
)
def test_every_offered_size_works(
    mechanism: tuple[int, str], low: int, high: int, works: range | set[int]
) -> None:
    """The second row counts in bits, as some modules do."""
    _offered(_Module(works), _entry(*mechanism, low, high))
    assert classification.get_records() == []


@pytest.mark.parametrize(
    ("start", "then", "text"),
    [
        (0, _GENERAL, "C_Sign refused 24 bytes with CKR_GENERAL_ERROR; C_Sign refused 32 bytes"),
        (_RANGE, 0, "C_SignInit refused 24 bytes with CKR_KEY_SIZE_RANGE"),
    ],
)
def test_an_offered_size_that_does_not_work_is_told(start: int, then: int, text: str) -> None:
    with pytest.raises(pytest.xfail.Exception, match=text):
        _offered(_Module({16}, start, then), _entry(*_XCBC, 16, 32))


def test_the_limits_of_an_hmac_are_tried() -> None:
    for works in (range(15, 513), range(14, 512)):
        with pytest.raises(pytest.xfail.Exception, match="says 14 to 512"):
            _offered(_Module(works), _entry(*_HMAC, 14, 512))


def test_an_rsa_key_that_is_too_small_for_the_digest() -> None:
    module = _Module(range(95, 513), 0, _GENERAL)
    with pytest.raises(pytest.xfail.Exception, match="says 512 to 4096 .* refused 512 bits"):
        _offered(module, _entry(*_RSA, 512, 4096))
    module = _Module(range(95, 513), 0, _GENERAL)
    module.smallest_pair = 1024  # then the key of 512 bits is imported
    with pytest.raises(pytest.xfail.Exception, match="says 512 to 4096 .* refused 512 bits"):
        _offered(module, _entry(*_RSA, 512, 4096))
    module = _Module(range(95, 513), 0, _GENERAL)
    _offered(module, _entry(*_RSA, 1024, 16384))
    assert module.pairs == 3  # 1024, 2048 and 4096 bits, and nothing larger


@pytest.mark.parametrize(("mechanism", "usual"), [(_XCBC, 16), (_POLY, 32), (_DES3, 24)])
def test_a_wrong_length_refused_at_the_start_passes(mechanism: tuple[int, str], usual: int) -> None:
    _others(_Module({usual}), _entry(*mechanism, usual, usual))
    assert classification.get_records() == []


@pytest.mark.parametrize(("mechanism", "usual"), [(_XCBC, 16), (_POLY, 32), (_DES3, 24)])
def test_a_wrong_length_refused_too_late_is_told(mechanism: tuple[int, str], usual: int) -> None:
    with pytest.raises(pytest.xfail.Exception, match="only C_Sign refused it with CKR_GENERAL_ERR"):
        _others(_Module({usual}, 0, _GENERAL), _entry(*mechanism, usual, usual))


def test_another_code_from_the_start_is_told() -> None:
    other = int(ck.CKR_MECHANISM_INVALID)
    with pytest.raises(pytest.xfail.Exception, match="31 bytes with CKR_MECHANISM_INVALID"):
        _others(_Module({32}, other), _entry(*_POLY, 32, 32))


def test_a_key_of_a_length_that_does_not_exist_works() -> None:
    with pytest.raises(pytest.fail.Exception, match="31 bytes, a length that does not exist"):
        _others(_Module(range(64)), _entry(*_POLY, 32, 32))


def test_a_longer_key_than_announced_may_work() -> None:
    _others(_Module(range(14, 600)), _entry(*_HMAC, 14, 512))
    assert classification.get_records() == []


def test_a_shorter_key_than_announced_works() -> None:
    with pytest.raises(
        pytest.xfail.Exception, match="says 14 to 512 .* works with a key of 1 byte"
    ):
        _others(_Module(range(600)), _entry(*_HMAC, 14, 512))


def test_a_key_that_the_module_does_not_make_shows_nothing() -> None:
    module = _Module({32})
    module.smallest_import = 32
    with pytest.raises(pytest.skip.Exception, match="makes no key of another size"):
        _others(module, _entry(*_POLY, 32, 32))


def test_the_test_says_so_if_it_knows_no_other_size() -> None:
    """That is a limit of the test, and not of the token."""
    module = _Module(range(5000))
    with pytest.raises(pytest.skip.Exception, match="no size outside .* is known here"):
        _others(module, _entry(*_HMAC, 1, 4096))
    assert not module.objects


def test_a_mechanism_with_parameter_sets_is_not_compared() -> None:
    dsa = (int(ck.CKM_DSA_SHA256), "DSA_SHA256")
    with pytest.raises(pytest.skip.Exception, match="give the size of its keys"):
        _offered(_Module(set()), _entry(*dsa, 1024, 3072))


@pytest.mark.parametrize(
    ("start", "then", "text"),
    [(_RANGE, 0, "C_SignInit.* was refused with"), (0, _GENERAL, "C_Sign.* refused valid data")],
)
def test_a_mechanism_that_refuses_the_usual_key_does_not_work(
    start: int, then: int, text: str
) -> None:
    for run in (_offered, _others):
        with pytest.raises(pytest.xfail.Exception, match=text):
            run(_Module(set(), start, then), _entry(*_XCBC, 16, 32))


def test_an_undefined_code_is_not_lost() -> None:
    """For a size in the range, and for the key that is no key of the algorithm."""
    for run in (_offered, _others):
        with pytest.raises(CkrAssertionError):
            run(_Module({16}, 0x7FFFFFF1), _entry(*_XCBC, 16, 32))


def test_a_token_with_one_size_only_shows_nothing() -> None:
    module = _Module({32})
    module.smallest_import = 32
    with pytest.raises(pytest.skip.Exception, match="only the usual size"):
        _offered(module, _entry(*_HMAC, 14, 32))


def test_a_range_without_a_meaning_is_not_compared() -> None:
    for low, high in ((0, 0), (32, 16)):
        with pytest.raises(pytest.skip.Exception, match="tells no range"):
            _offered(_Module({16}), _entry(*_XCBC, low, high))
