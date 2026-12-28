"""A token need not have the usual key size: the first one that it takes is used everywhere."""

from __future__ import annotations

import ast
import ctypes
import json
import subprocess
import sys
from functools import partial
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa

from pkcs11_check import classification, compliance
from pkcs11_check.raw.ec import encode_named_curve_parameters
from pkcs11_check.raw.pack import attr_bool, mech_simple
from pkcs11_check.raw.rv import (
    ASSUMED_NEW,
    Asked,
    CkrAssertionError,
    expect_rv,
    last_call,
    note_accepted,
    share_requests,
)
from pkcs11_check.raw.types_std import (
    CK_OBJECT_HANDLE,
    CKA_ALWAYS_AUTHENTICATE,
    CKA_DERIVE,
    CKA_MODULUS,
    CKA_PUBLIC_EXPONENT,
    CKA_TOKEN,
    CKA_VALUE_LEN,
    CKK_AES,
    CKM_AES_KEY_GEN,
    CKM_ECDSA_SHA256,
    CKM_ECDSA_SHA384,
    CKM_ECDSA_SHA512,
    CKM_HASH_ML_DSA,
    CKM_ML_KEM_KEY_PAIR_GEN,
    CKM_RSA_PKCS_OAEP,
    CKM_SHA256,
    CKM_SHA_1,
    CKP_ML_KEM_768,
    CKP_ML_KEM_1024,
    CKR_ARGUMENTS_BAD,
    CKR_ATTRIBUTE_VALUE_INVALID,
    CKR_BUFFER_TOO_SMALL,
    CKR_CURVE_NOT_SUPPORTED,
    CKR_DEVICE_ERROR,
    CKR_DEVICE_MEMORY,
    CKR_FUNCTION_FAILED,
    CKR_GENERAL_ERROR,
    CKR_KEY_SIZE_RANGE,
    CKR_MECHANISM_INVALID,
    CKR_MECHANISM_PARAM_INVALID,
    CKR_OK,
    CKR_OPERATION_NOT_VALIDATED,
    CKR_PARAMETER_SET_NOT_SUPPORTED,
    CKR_TEMPLATE_INCONSISTENT,
    CKR_USER_NOT_LOGGED_IN,
)
from pkcs11_check.testcases import (
    _ec_export,
    _key_pairs,
    _oaep,
    _parameter_sets,
    mechanism_helpers,
    test_buffers,
)
from pkcs11_check.testcases import _usable_sizes as sizes
from pkcs11_check.testcases._probes import ckr_raw_buffer, output_length
from pkcs11_check.testcases._usable_sizes import AES, EC, ML_KEM, RSA
from pkcs11_check.testcases.conftest import require_operational_aes_keygen
from pkcs11_check.testcases.security import test_api_security

_TESTCASES = Path(sizes.__file__).parent


class _Token:
    """Makes keys of the sizes in ``has``, unless ``refuses`` says no to the template."""

    def __init__(self, *has: Any, rv: int = CKR_KEY_SIZE_RANGE) -> None:
        self.has, self.rv = has, int(rv)
        self.asked: list[Any] = []

    def make(self, size: Any) -> int:
        self.asked.append(size)
        rv = CKR_OK if size in self.has else self.rv
        expect_rv(rv, CKR_OK, operation="C_GenerateKey", request=("generate", size))
        return len(self.asked)


_RSA_KEY = sizes.SizedKey(1, RSA, 2048)
#: One request, for the tests in which there is no other.
_take = partial(sizes.with_usable_size, asked="a key")


def _notes() -> list[str]:
    return [each.description for each in compliance.get_notes()]


@pytest.fixture(autouse=True)
def _clean() -> None:
    compliance.clear_notes()
    classification.clear()


def test_a_token_with_the_usual_size_sees_the_same_calls() -> None:
    token = _Token(256, 128, 192)
    assert _take(AES, 256, token.make) == (256, 1)
    assert _take(AES, 128, token.make) == (128, 2)
    assert token.asked == [256, 128]
    assert _notes() == []


@pytest.mark.parametrize(
    ("kind", "usual", "only", "tried"),
    [
        (AES, 256, 128, [256, 128]),
        (AES, 256, 192, [256, 128, 192]),
        (AES, 128, 256, [128, 256]),
        (RSA, 2048, 4096, [2048, 3072, 4096]),
        (EC, "secp256r1", "secp521r1", ["secp256r1", "secp384r1", "secp521r1"]),
    ],
)
def test_the_first_size_that_works_is_used_from_then_on(
    kind: str, usual: Any, only: Any, tried: list[Any]
) -> None:
    token = _Token(only)
    assert _take(kind, usual, token.make)[0] == only
    assert token.asked == tried
    compliance.clear_notes()  # the next test
    assert sizes.expected_size(kind, usual, "a key") == only
    assert _take(kind, usual, token.make)[0] == only
    assert token.asked == [*tried, only]
    assert len(_notes()) == 1  # every test says so


def test_the_note_names_both_sizes_and_the_answer() -> None:
    _take(AES, 256, _Token(128).make)
    (text,) = _notes()
    assert "256 bits" in text and "128 bits" in text and "CKR_KEY_SIZE_RANGE" in text
    compliance.clear_notes()
    sets = sizes.SIZES[ML_KEM]
    _take(ML_KEM, sets[0], _Token(sets[1]).make)
    (text,) = _notes()
    assert "ML_KEM_768" in text and "ML_KEM_1024" in text


@pytest.mark.parametrize(
    "rv",
    [
        CKR_ATTRIBUTE_VALUE_INVALID,
        CKR_TEMPLATE_INCONSISTENT,
        CKR_ARGUMENTS_BAD,
        CKR_CURVE_NOT_SUPPORTED,
        CKR_PARAMETER_SET_NOT_SUPPORTED,
        CKR_OPERATION_NOT_VALIDATED,
        CKR_FUNCTION_FAILED,
        0x80000010,
    ],
)
def test_any_code_that_can_be_about_the_size_will_do(rv: int) -> None:
    assert _take(AES, 256, _Token(128, rv=rv).make)[0] == 128


@pytest.mark.parametrize(
    "rv",
    [CKR_DEVICE_ERROR, CKR_GENERAL_ERROR, CKR_DEVICE_MEMORY, CKR_MECHANISM_INVALID, 0x1234567],
)
def test_a_fault_is_not_answered_with_another_size(rv: int) -> None:
    token = _Token(128, rv=rv)
    with pytest.raises(CkrAssertionError) as caught:
        _take(AES, 256, token.make)
    assert caught.value.rv == rv
    assert token.asked == [256]


def test_a_fault_with_another_size_is_reported() -> None:
    def make(size: int) -> int:
        rv = CKR_KEY_SIZE_RANGE if size == 256 else CKR_DEVICE_ERROR
        expect_rv(rv, CKR_OK, operation="C_GenerateKey")
        return 1

    with pytest.raises(CkrAssertionError) as caught:
        _take(AES, 256, make)
    assert caught.value.rv == CKR_DEVICE_ERROR


@pytest.mark.parametrize("rv", [CKR_FUNCTION_FAILED, 0x80000010])
def test_an_error_that_happens_once_does_not_make_a_size_missing(rv: int) -> None:
    """Such a code gives no reason, so the refused size is asked for once more."""
    asked, thrown_away = [], []

    def make(size: int) -> int:
        asked.append(size)
        expect_rv(rv if len(asked) == 1 else CKR_OK, CKR_OK, operation="C_GenerateKey")
        return len(asked)

    with pytest.raises(CkrAssertionError) as caught:
        _take(AES, 256, make, discard=thrown_away.append)
    assert caught.value.rv == rv
    assert asked == [256, 128, 256] and thrown_away == [2, 3]
    assert _notes() == [] and sizes.expected_size(AES, 256, "a key") == 256

    token = _Token(128, rv=rv)
    sizes.reset_usable_sizes()
    _take(AES, 256, token.make)
    _take(AES, 256, token.make)
    assert token.asked == [256, 128, 256, 128]


def test_an_operation_that_was_started_is_not_started_twice() -> None:
    asked = []

    def start(size: int) -> None:
        asked.append(size)
        expect_rv(CKR_FUNCTION_FAILED if size == 256 else CKR_OK, CKR_OK, operation="C_SignInit")

    _take(AES, 256, start, confirm=False)
    assert asked == [256, 128]


@pytest.mark.parametrize("refused", [0, CKR_MECHANISM_PARAM_INVALID, CKR_FUNCTION_FAILED])
def test_oaep_has_another_hash_after_a_refusal(
    monkeypatch: pytest.MonkeyPatch, refused: int
) -> None:
    key = rsa.generate_private_key(65537, 2048)
    asked: list[int] = []

    def encrypt(*args: Any, mech_param: Any) -> bytes:
        chosen = int(mech_param.params.hashAlg)
        asked.append(chosen)
        if refused and chosen == CKM_SHA_1:
            raise CkrAssertionError("refused", int(refused), "C_EncryptInit")
        name = hashes.SHA1() if chosen == CKM_SHA_1 else hashes.SHA256()  # nosec B303
        host = padding.OAEP(mgf=padding.MGF1(name), algorithm=name, label=None)
        return key.public_key().encrypt(args[-1], host)

    monkeypatch.setattr(_oaep, "encrypt_single", encrypt)
    rs = SimpleNamespace(raw=None, sh=1)
    for _ in range(2):
        oaep, sealed = _oaep.oaep_encrypt(rs, _RSA_KEY, b"text")
        assert key.decrypt(sealed, oaep.padding) == b"text"
    confirmed = [CKM_SHA_1] if refused == CKR_FUNCTION_FAILED else []
    expected = [CKM_SHA_1, CKM_SHA256, *confirmed, CKM_SHA256] if refused else [CKM_SHA_1] * 2
    assert asked == [int(each) for each in expected]
    assert len(_notes()) == bool(refused)


def test_without_any_size_the_first_refusal_counts_and_is_not_asked_for_again() -> None:
    token = _Token(rv=CKR_TEMPLATE_INCONSISTENT)
    for tried in ([256, 128, 192], [256, 128, 192, 256]):
        with pytest.raises(CkrAssertionError) as caught:
            _take(AES, 256, token.make, asked="sensitive")
        assert caught.value.rv == CKR_TEMPLATE_INCONSISTENT and caught.value.__context__ is None
        assert token.asked == tried
    assert _notes() == []
    # Another template may be fine, so it is asked for with every size.
    token.has = (192,)
    assert _take(AES, 256, token.make, asked="ordinary")[0] == 192


def test_a_refused_template_is_not_taken_for_a_refused_size() -> None:
    """Once the size is known to work, its refusal is about something else."""
    token = _Token(256)
    _take(AES, 256, token.make)
    token.has = (128,)
    with pytest.raises(CkrAssertionError):
        _take(AES, 256, token.make)
    assert token.asked == [256, 256]


def test_the_known_size_tells_what_a_refusal_is_about() -> None:
    token = _Token(128)
    _take(AES, 128, token.make)
    token.has = ()
    with pytest.raises(CkrAssertionError):
        _take(AES, 256, token.make)
    assert token.asked == [128, 256, 128]  # 128 is known, so 192 would tell nothing


def test_every_test_with_another_size_rests_on_the_refusal() -> None:
    """If an earlier file got the usual size, each of these tests is wrong about the token."""
    token, seen = _Token(128), []
    for _ in range(3):
        notes: list[dict[str, str]] = []
        share_requests(notes.append)
        _take(AES, 256, token.make)
        seen.append({each[ASSUMED_NEW] for each in notes if ASSUMED_NEW in each})
    assert seen[0] and seen[0] == seen[1] == seen[2]


def test_a_size_that_works_after_all_is_used_again() -> None:
    token = _Token(128)
    _take(AES, 256, token.make)
    sizes.remember_size(AES, 256, 7, "a key")
    token.has = (128, 256)
    assert _take(AES, 256, token.make)[0] == 256


def test_a_probe_process_starts_with_what_its_parent_knows() -> None:
    _take(AES, 256, _Token(128).make)
    given = json.loads(json.dumps(sizes.sizes_for_a_probe()))

    sizes.reset_usable_sizes()  # the child
    sizes.start_probe_with(given)
    token = _Token(128)
    assert _take(AES, 256, token.make)[0] == 128
    assert token.asked == [128]


def test_a_probe_tells_its_parent_what_it_found(capsys: pytest.CaptureFixture[str]) -> None:
    sizes.start_probe_with(None)
    _take(ML_KEM, sizes.SIZES[ML_KEM][0], _Token(sizes.SIZES[ML_KEM][1]).make)
    printed = capsys.readouterr().out + "OK:probe\n"

    sizes.reset_usable_sizes()  # the parent
    compliance.clear_notes()
    assert sizes.take_sizes_of_probe(printed) == "OK:probe\n"
    assert sizes.expected_size(ML_KEM, CKP_ML_KEM_768, "a key") == CKP_ML_KEM_1024
    assert len(_notes()) == 1


def test_a_normal_token_gives_a_probe_nothing_new() -> None:
    _take(AES, 256, _Token(256).make)
    assert sizes.sizes_for_a_probe() == []


@pytest.mark.parametrize("unit", [1, 8])
def test_the_range_of_the_generator_is_a_hint(monkeypatch: pytest.MonkeyPatch, unit: int) -> None:
    told = {"min_key_size": 3072 // unit, "max_key_size": 4096 // unit}
    monkeypatch.setattr(sizes.recipes, "get_mechanism_info", lambda *_args: told)
    session: Any = type("Session", (), {"raw": None, "slot_id": 0})
    assert sizes.normal_size(session, RSA) == 3072
    _take(RSA, 2048, _Token(4096).make)  # what the token did counts more
    assert sizes.normal_size(session, RSA) == 4096


def test_the_range_of_the_ec_generator_names_a_curve(monkeypatch: pytest.MonkeyPatch) -> None:
    told = {"min_key_size": 384, "max_key_size": 521}
    monkeypatch.setattr(sizes.recipes, "get_mechanism_info", lambda *_args: told)
    session: Any = SimpleNamespace(raw=None, slot_id=0)
    assert sizes.normal_size(session, EC) == "secp384r1"
    assert sizes.normal_size(session, EC, "secp521r1") == "secp521r1"


def _patched_recipe(monkeypatch: pytest.MonkeyPatch, name: str, token: _Token, at: int) -> None:
    """The recipe ``name`` asks ``token``; the size is its argument number ``at``."""
    monkeypatch.setattr(sizes.recipes, name, lambda *args, **_kwargs: token.make(args[at]))


def test_the_length_of_an_aes_value_follows_the_key(monkeypatch: pytest.MonkeyPatch) -> None:
    token = _Token(256)
    _patched_recipe(monkeypatch, "gen_aes_key", token, 2)
    key = sizes.gen_aes_key(None, 1, 128, {})
    assert token.asked == [128, 256]
    assert sizes.aes_len(key) == 32


def test_only_an_aes_size_can_be_replaced(monkeypatch: pytest.MonkeyPatch) -> None:
    """Neither a size that is wrong on purpose nor a key of another mechanism."""
    token = _Token(256)
    _patched_recipe(monkeypatch, "gen_aes_key", token, 2)
    for arguments in ((None, 1, 100, {}), (None, 1, 128, {}, CKM_SHA256)):
        with pytest.raises(CkrAssertionError):
            sizes.gen_aes_key(*arguments)
    assert token.asked == [100, 128]


@pytest.mark.parametrize("needs", [None, _key_pairs.KeyUse.SIGN])
def test_the_length_of_a_signature_follows_the_rsa_pair(
    monkeypatch: pytest.MonkeyPatch, needs: _key_pairs.KeyUse | None
) -> None:
    token = _Token(3072)
    monkeypatch.setattr(
        sizes.recipes, "gen_rsa_keypair", lambda _raw, _sh, bits, **_: (token.make(bits), 9)
    )
    with pytest.raises(CkrAssertionError):
        _key_pairs.gen_rsa_keypair(None, 1, 2048, needs, exact=True)
    assert set(token.asked) == {2048}
    public, private = _key_pairs.gen_rsa_keypair(None, 1, 2048, needs)
    assert token.asked[-1] == 3072
    assert sizes.rsa_len(public) == sizes.rsa_len(private) == 384


def test_a_pair_of_another_parameter_set(monkeypatch: pytest.MonkeyPatch) -> None:
    token = _Token(CKP_ML_KEM_1024, rv=CKR_PARAMETER_SET_NOT_SUPPORTED)

    def generate(_raw: Any, _sh: int, _mechanism: int, **given: Any) -> tuple[int, int]:
        (parameter_set,) = given["pub_base"]
        return token.make(parameter_set.storage.value), 9

    monkeypatch.setattr(sizes.recipes, "gen_keypair", generate)
    public, _private = _key_pairs.gen_pqc_keypair(
        None, 1, CKM_ML_KEM_KEY_PAIR_GEN, CKP_ML_KEM_768, {}, {}
    )
    assert token.asked == [CKP_ML_KEM_768, CKP_ML_KEM_1024]
    assert sizes.ml_kem_ciphertext_len(public) == 1568


def test_a_token_without_any_parameter_set_is_not_skipped() -> None:
    """A test that takes any set shows that the mechanism does not work at all."""

    def refuse(_size: int) -> int:
        code = int(CKR_PARAMETER_SET_NOT_SUPPORTED)
        raise CkrAssertionError("refused", code, "C_GenerateKeyPair")

    for _again in range(2):
        with pytest.raises(CkrAssertionError) as caught:
            sizes.with_usable_size(sizes.ML_KEM, CKP_ML_KEM_768, refuse, asked="none works")
        assert _parameter_sets.skip_reason(caught.value) is None
    with pytest.raises(CkrAssertionError) as caught:
        refuse(CKP_ML_KEM_768)
    assert _parameter_sets.skip_reason(caught.value) is not None


@pytest.mark.parametrize(
    ("announced", "size", "code", "skipped"),
    [
        ((1952, 1952), 1312, CKR_KEY_SIZE_RANGE, True),
        ((1952, 1952), 2592, CKR_ATTRIBUTE_VALUE_INVALID, True),
        ((1952, 1952), 1952, CKR_KEY_SIZE_RANGE, False),
        ((1312, 2592), 1952, CKR_KEY_SIZE_RANGE, False),
        ((1952, 1952), 1312, CKR_DEVICE_ERROR, False),
        ((0, 0), 1312, CKR_KEY_SIZE_RANGE, False),
        ((128, 256), 1312, CKR_KEY_SIZE_RANGE, False),  # another unit says nothing
    ],
)
def test_a_key_outside_the_announced_sizes_is_no_fault(
    monkeypatch: pytest.MonkeyPatch,
    announced: tuple[int, int],
    size: int,
    code: int,
    skipped: bool,
) -> None:
    """A token may have only some of the parameter sets, and here it says which."""
    info = dict(zip(("min_key_size", "max_key_size"), announced, strict=True))
    monkeypatch.setattr(sizes.recipes, "get_mechanism_info", lambda *_args: info)
    rs = SimpleNamespace(raw=None, slot_id=0)
    refused = CkrAssertionError("refused", int(code), "C_CreateObject")

    def ask() -> None:
        sizes_of = {1312, 1952, 2592}
        _parameter_sets.skip_if_never_offered(rs, CKM_HASH_ML_DSA, refused, size, sizes_of)

    if skipped:
        with pytest.raises(pytest.skip.Exception, match=f"{size} bytes"):
            ask()
    else:
        ask()


class _AesOnly:
    """The function table of a token that makes AES keys of one size."""

    def __init__(self, bits: int, rv: int = CKR_KEY_SIZE_RANGE) -> None:
        self.bits, self.rv = bits, int(rv)
        self.asked: list[int] = []

    def C_GenerateKey(self, _sh: int, _mech: Any, attrs: Any, count: int, key: Any) -> int:  # noqa: N802
        length = next(each for each in attrs[:count] if each.type == CKA_VALUE_LEN)
        self.asked.append(8 * ctypes.cast(length.pValue, ctypes.POINTER(ctypes.c_ulong))[0])
        if self.asked[-1] != self.bits:
            return self.rv
        key._obj.value = 40 + len(self.asked)
        return int(CKR_OK)

    def C_DestroyObject(self, _sh: int, _key: Any) -> int:  # noqa: N802
        return int(CKR_OK)

    def session(self) -> Any:
        return SimpleNamespace(raw=self, sh=1, slot_id=0, has_mechanism=lambda _name: True)


@pytest.mark.parametrize("bits", [128, 192, 256])
def test_the_check_for_aes_keys_accepts_every_size(bits: int) -> None:
    """A token with AES-256 only was reported as one that makes no AES keys."""
    token = _AesOnly(bits)
    require_operational_aes_keygen(token.session())
    require_operational_aes_keygen(token.session())
    assert token.asked.count(bits) == 2
    assert all(token.asked.count(other) <= 1 for other in {128, 192, 256} - {bits})


def test_a_token_without_aes_keys_is_still_reported() -> None:
    token = _AesOnly(0)
    with pytest.raises(pytest.xfail.Exception, match="key generation is not operational"):
        require_operational_aes_keygen(token.session())
    assert sorted(token.asked) == [128, 192, 256]


def test_the_key_of_a_mechanism_test_has_a_size_of_the_token() -> None:
    token, every = _AesOnly(192), (128, 192, 256)
    mech = mech_simple(CKM_AES_KEY_GEN)
    generate = partial(mechanism_helpers._generate_key, token.session())
    assert generate(int(CKM_AES_KEY_GEN), mech, {}, 256, every) == (CKR_OK, 43)
    assert token.asked == [256, 128, 192]
    # There is no such choice for a mechanism with one size, or for another kind of key.
    assert generate(int(CKM_AES_KEY_GEN), mech, {}, 128, (128,)) == (CKR_KEY_SIZE_RANGE, 0)
    assert generate(0, mech, {}, 256, every) == (CKR_KEY_SIZE_RANGE, 0)
    assert token.asked[3:] == [128, 256]


def test_a_key_of_another_size_does_not_make_the_refusal_a_fault() -> None:
    """The call layer sees only that this generator has worked before."""
    token = _AesOnly(128)
    asked = Asked("C_GenerateKey", int(CKM_AES_KEY_GEN))
    note_accepted(asked)  # by a test that wants 128 bits and nothing else

    def ask(bits: int) -> tuple[int, int]:
        rv, key = int(CKR_OK) if bits == token.bits else token.rv, 7
        last_call.seen = (asked, rv)
        return rv, key

    assert sizes.ask_with_usable_size(AES, 256, ask, asked="a key") == (CKR_OK, 7)

    def make(bits: int) -> int:
        expect_rv(ask(bits)[0], CKR_OK)
        return 7

    sizes.reset_usable_sizes()
    assert _take(AES, 256, make) == (128, 7)


def test_another_value_of_an_attribute_is_another_request() -> None:
    """After a refusal with every size only the same request is not tried with all of them."""
    token = _AesOnly(0)
    for value in (True, True, False):
        rv, key = sizes.ask_for_aes_key(token, 1, 256, attr_bool(CKA_TOKEN, value))
        assert (rv, key) == (CKR_KEY_SIZE_RANGE, 0)
    assert token.asked == [256, 128, 192] + [256] + [256, 128, 192]


def test_a_caller_that_judges_the_answer_gets_the_first_refusal() -> None:
    answers = {256: CKR_KEY_SIZE_RANGE, 128: CKR_ARGUMENTS_BAD, 192: CKR_TEMPLATE_INCONSISTENT}
    rv, made = sizes.ask_with_usable_size(
        AES, 256, lambda bits: (int(answers[bits]), 0), asked="a key"
    )
    assert (rv, made) == (CKR_KEY_SIZE_RANGE, None)


@pytest.mark.parametrize(
    ("name", "host", "fits"),
    [
        ("secp256r1", ec.SECP256R1(), CKM_ECDSA_SHA256),
        ("secp384r1", ec.SECP384R1(), CKM_ECDSA_SHA384),
        ("secp521r1", ec.SECP521R1(), CKM_ECDSA_SHA512),
    ],
)
def test_the_curve_of_a_pair(
    monkeypatch: pytest.MonkeyPatch, name: str, host: ec.EllipticCurve, fits: int
) -> None:
    """The host knows the curve that the pair is on, with its lengths and its order."""
    names = {encode_named_curve_parameters(each): each for each in sizes.SIZES[EC]}
    token = _Token(name, rv=CKR_CURVE_NOT_SUPPORTED)
    monkeypatch.setattr(
        _key_pairs, "gen_ec_keypair", lambda _raw, _sh, oid, *_a, **_k: (token.make(names[oid]), 9)
    )
    public, _private = _key_pairs.gen_nist_keypair(None, 1)
    assert token.asked[-1] == name
    curve = _ec_export.nist_curve(public)
    assert curve.host.name == host.name and curve.fits == fits
    assert curve.size == (host.key_size + 7) // 8
    # The order: the private value 1 less than it is valid, and the order itself is not.
    ec.derive_private_key(curve.order - 1, host)
    with pytest.raises(ValueError):
        ec.derive_private_key(curve.order, host)


def test_the_line_of_a_probe_is_one_write(monkeypatch: pytest.MonkeyPatch) -> None:
    """Two threads of a probe can find a size at the same time."""
    written: list[str] = []
    stream = SimpleNamespace(write=written.append, flush=lambda: None)
    sizes.start_probe_with({})
    monkeypatch.setattr(sizes.sys, "stdout", stream)
    _take(RSA, 2048, _Token(3072).make)
    monkeypatch.undo()
    (line,) = written
    assert line.startswith(sizes.PROBE_PREFIX) and line.endswith("\n")


class _WrappingAesOnly(_AesOnly):
    """It wraps with CKM_AES_KEY_WRAP too, keys of the one size that it has."""

    def C_WrapKey(  # noqa: N802
        self, _sh: int, _mech: Any, _wrapping: int, _key: int, out: Any, length: Any
    ) -> int:
        needed = self.bits // 8 + 8
        short = out is not None and length._obj.value < needed
        length._obj.value = needed
        return int(CKR_BUFFER_TOO_SMALL) if short else int(CKR_OK)


def test_a_probe_wraps_a_key_of_a_size_of_the_token(capsys: pytest.CaptureFixture[str]) -> None:
    token = _WrappingAesOnly(256)
    ckr_raw_buffer._wrap_key_buffer_too_small(SimpleNamespace(raw=token, sh=1))  # type: ignore[arg-type]
    lines = capsys.readouterr().out.splitlines()
    assert "NEEDED:40" in lines and "RETRY_OUTPUT_CORRECT:1" in lines
    assert token.asked == [256, 128, 256]


def test_the_key_of_the_oversize_probe_has_the_length_of_the_token(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    token = _AesOnly(128)
    imported: list[int] = []
    monkeypatch.setattr(output_length, "told_attribute", lambda *_a: None)
    monkeypatch.setattr(
        output_length,
        "import_secret_key",
        lambda _raw, _sh, _type, value, **_kw: imported.append(len(value)) or 7,
    )
    key, value = output_length._setup_key(token, 1, int(CKK_AES))
    assert (key, value and len(value), imported) == (7, 16, [16])


class _Signer3072:
    """A token with RSA of 3072 bits only: its signatures are 384 bytes long."""

    def C_SignInit(self, *_args: Any) -> int:  # noqa: N802
        return int(CKR_OK)

    def C_SignUpdate(self, *_args: Any) -> int:  # noqa: N802
        return int(CKR_OK)

    def C_SignFinal(self, _sh: int, out: Any, length: Any) -> int:  # noqa: N802
        short = out is not None and length._obj.value < 384
        length._obj.value = 384
        return int(CKR_BUFFER_TOO_SMALL) if short else int(CKR_OK)


def test_buffer_tests_of_signatures_take_the_length_of_the_pair(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def keypair(_rs: Any) -> tuple[int, int]:
        token = _Token(3072)
        return _take(RSA, 2048, lambda bits: (token.make(bits) and 8, 9))[1]

    monkeypatch.setattr(test_buffers, "_gen_rsa_sign_buffer_keypair", keypair)
    monkeypatch.setattr(test_buffers, "sign_single", lambda *_a, **_k: bytes(384))
    monkeypatch.setattr(test_buffers, "verify_single", lambda *_a, **_k: True)
    monkeypatch.setattr(test_buffers, "destroy_quietly", lambda *_a: None)
    monkeypatch.setattr(test_buffers, "skip_unless_mechanism_flag", lambda *_a: None)
    monkeypatch.setattr(test_buffers.key_login, "log_in", lambda *_a: None)
    rs = SimpleNamespace(raw=_Signer3072(), sh=1)
    test_buffers.TestSignBufferSizes().test_sign_empty(rs)
    test_buffers.TestOutputBufferEdgeCases().test_sign_final_buffer_too_small_then_correct(rs)


def _refusing_sha1(*_args: Any, mech_param: Any) -> bytes:
    if mech_param.params.hashAlg == CKM_SHA_1:
        raise CkrAssertionError("refused", int(CKR_MECHANISM_PARAM_INVALID), "C_EncryptInit")
    return b"sealed"


def test_ciphertexts_that_must_not_open_get_the_hash_that_the_token_takes(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Else each of them would be refused for the hash, and the test would compare nothing."""
    monkeypatch.setattr(_oaep, "encrypt_single", _refusing_sha1)
    assert (
        _oaep.oaep_for(SimpleNamespace(raw=None, sh=1), _RSA_KEY).packed.params.hashAlg
        == CKM_SHA256
    )


def test_a_token_that_encrypts_nothing_keeps_the_usual_hash(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def encrypt(*_args: Any, **_kwargs: Any) -> bytes:
        raise CkrAssertionError("no", int(CKR_GENERAL_ERROR), "C_EncryptInit")

    monkeypatch.setattr(_oaep, "encrypt_single", encrypt)
    assert (
        _oaep.oaep_for(SimpleNamespace(raw=None, sh=1), _RSA_KEY).packed.params.hashAlg == CKM_SHA_1
    )


def test_only_the_oaep_parameter_of_a_mechanism_is_replaced() -> None:
    seen: list[Any] = []
    assert _oaep.with_usable_param(int(CKM_AES_KEY_GEN), None, seen.append, asked="x")[0] is None
    param, _ = _oaep.with_usable_param(
        int(CKM_RSA_PKCS_OAEP), None, lambda each: _refusing_sha1(mech_param=each), asked="x"
    )
    assert seen == [None] and param is not None and param.params.hashAlg == CKM_SHA256


class _Policy:
    """A token that refuses the ``short`` size for one use, and has it for every other use."""

    def __init__(self, short: Any, use: str) -> None:
        self.short, self.use = short, use
        self.asked: list[tuple[str, Any]] = []

    def key(self, kind: str, use: str, usual: Any) -> tuple[Any, int]:
        def make(size: Any) -> int:
            self.asked.append((use, size))
            refused = size == self.short and use == self.use
            expect_rv(CKR_KEY_SIZE_RANGE if refused else CKR_OK, CKR_OK, operation="C_GenerateKey")
            return len(self.asked)

        size, key = sizes.with_usable_size(kind, usual, make, asked=use)
        return size, key


@pytest.mark.parametrize(
    ("kind", "short", "use", "instead"),
    [
        (AES, 128, "wrap", 256),
        (RSA, 2048, "sign", 3072),
        (EC, "secp256r1", "derive", "secp384r1"),
    ],
)
@pytest.mark.parametrize("order", [("other", "limited"), ("limited", "other")])
def test_a_refusal_counts_for_its_own_request_only(
    kind: str, short: Any, use: str, instead: Any, order: tuple[str, str]
) -> None:
    """In any order: no use loses a size that the token has for it, and none gives up."""
    token = _Policy(short, use)
    uses = {"limited": use, "other": "encrypt"}
    got = {each: token.key(kind, uses[each], short)[0] for each in order * 2}
    assert got == {"limited": instead, "other": short}
    assert token.asked.count((use, short)) == 1
    assert ("encrypt", instead) not in token.asked


def test_the_note_does_not_say_that_the_token_has_no_such_size() -> None:
    _Policy(128, "wrap").key(AES, "wrap", 128)
    (text,) = _notes()
    assert "refused this request" in text and "makes no" not in text


def test_every_key_has_its_own_length() -> None:
    token = _Policy(2048, "sign")
    short, long = token.key(RSA, "decrypt", 2048)[1], token.key(RSA, "sign", 2048)[1]
    short_again = token.key(RSA, "decrypt", 2048)[1]
    assert [sizes.rsa_len(key) for key in (short, long, short_again)] == [256, 384, 256]


def test_a_new_key_with_an_old_handle_has_its_own_length() -> None:
    for size in (3072, 2048):
        _size, pair = sizes.with_usable_size(RSA, size, lambda _bits: (8, 9), asked="sign")
        assert pair == (8, 9)
        assert sizes.rsa_len(pair[0]) == sizes.rsa_len(pair[1]) == size // 8


def test_what_a_probe_was_refused_changes_no_key_of_its_parent(
    capsys: pytest.CaptureFixture[str],
) -> None:
    token = _Policy(2048, "recover")
    assert token.key(RSA, "decrypt", 2048)[0] == 2048
    given = json.loads(json.dumps(sizes.sizes_for_a_probe()))
    sizes.reset_usable_sizes()  # the child
    sizes.start_probe_with(given)
    assert token.key(RSA, "recover", 2048)[0] == 3072
    printed = capsys.readouterr().out

    sizes.reset_usable_sizes()  # the parent
    token.key(RSA, "decrypt", 2048)
    assert sizes.take_sizes_of_probe(printed) == ""
    size, key = token.key(RSA, "decrypt", 2048)
    assert size == 2048 and sizes.rsa_len(key) == 256
    # The next probe with that request is not refused again.
    given = json.loads(json.dumps(sizes.sizes_for_a_probe()))
    sizes.reset_usable_sizes()
    sizes.start_probe_with(given)
    token.asked.clear()
    assert token.key(RSA, "recover", 2048)[0] == 3072
    assert token.asked == [("recover", 3072)]


def test_a_request_has_one_name_in_every_process() -> None:
    program = (
        "from pkcs11_check.testcases._key_pairs import KeyUse;"
        "from pkcs11_check.testcases._usable_sizes import _digest;"
        "print(_digest((KeyUse.SIGN.name, 3, ((1, b'x'), (2, True)))))"
    )
    done = subprocess.run(
        [sys.executable, "-c", program], capture_output=True, text=True, encoding="utf-8"
    )
    asked = (_key_pairs.KeyUse.SIGN.name, 3, ((1, b"x"), (2, True)))
    assert done.stdout.strip() == sizes._digest(asked), done.stderr


def test_a_key_of_the_wrong_size_does_not_change_the_expected_length() -> None:
    """The length is the one that was asked for, not the one that the token made."""
    made = {8: 2048}  # the token was asked for 3072 bits
    token = _Token(3072)
    _size, key = _take(RSA, 2048, lambda bits: token.make(bits) and 8)
    assert sizes.rsa_len(key) == 384 != made[key] // 8


def test_a_size_for_a_request_that_cannot_be_tried(monkeypatch: pytest.MonkeyPatch) -> None:
    """A size refused for one use is still the normal one if the token has it for another use."""
    told = {"min_key_size": 1024, "max_key_size": 4096}
    monkeypatch.setattr(sizes.recipes, "get_mechanism_info", lambda *_args: told)
    session: Any = SimpleNamespace(raw=None, slot_id=0)
    token = _Policy(2048, "sign")
    token.key(RSA, "sign", 2048)
    assert sizes.normal_size(session, RSA) == 3072
    token.key(RSA, "decrypt", 2048)
    assert sizes.normal_size(session, RSA) == 2048


def test_a_refused_empty_text_does_not_stop_the_other_hash(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def encrypt(*args: Any, mech_param: Any) -> bytes:
        if not args[-1]:
            raise CkrAssertionError("empty", int(CKR_ARGUMENTS_BAD), "C_Encrypt")
        return _refusing_sha1(mech_param=mech_param)

    monkeypatch.setattr(_oaep, "encrypt_single", encrypt)
    rs = SimpleNamespace(raw=None, sh=1)
    with pytest.raises(CkrAssertionError):
        _oaep.oaep_encrypt(rs, _RSA_KEY, b"")
    assert _oaep.oaep_encrypt(rs, _RSA_KEY, b"text")[0].packed.params.hashAlg == CKM_SHA256


#: The helpers that may take another size: where the size stands, and its name.
_REPLACING = {
    "gen_aes_key_or_xfail": (1, "bits"),
    "gen_rsa_keypair_or_xfail": (1, "bits"),
    "gen_aes_key": (2, "bits"),
    "gen_rsa_keypair": (2, "bits"),
    "ask_for_aes_key": (2, "bits"),
    "gen_pqc_keypair": (3, "parameter_set"),
    "with_usable_size": (1, "usual"),
    "ask_with_usable_size": (1, "usual"),
}


def _names(tree: ast.AST) -> set[str]:
    return {each.id for each in ast.walk(tree) if isinstance(each, ast.Name)}


def _listed_names(function: ast.FunctionDef, call: ast.Call) -> set[str]:
    """What ``parametrize`` and the loops around ``call`` give, except for a loop that counts."""
    listed: set[str] = set()
    for mark in function.decorator_list:
        if isinstance(mark, ast.Call) and ast.unparse(mark.func).endswith("parametrize"):
            for each in ast.walk(mark.args[0]):
                if isinstance(each, ast.Constant) and isinstance(each.value, str):
                    listed.update(name.strip() for name in each.value.split(","))
    for loop in ast.walk(function):
        if isinstance(loop, ast.For | ast.ListComp | ast.DictComp) and call in ast.walk(loop):
            for each in [loop] if isinstance(loop, ast.For) else loop.generators:
                if not ast.unparse(each.iter).startswith("range("):
                    listed |= _names(each.target)
    return listed


def _replaced_sizes(source: str) -> list[str]:
    """The tests that give a size from a list to a helper which may take another one."""
    if not any(name in source for name in _REPLACING):
        return []
    tree = ast.parse(source)
    own = {
        name.asname or name.name
        for each in ast.walk(tree)
        if isinstance(each, ast.ImportFrom) and not (each.module or "").endswith("recipes")
        for name in each.names
    }
    helpers = {name: where for name, where in _REPLACING.items() if name in own}
    functions = [each for each in ast.walk(tree) if isinstance(each, ast.FunctionDef)]
    found: list[str] = []
    before = -1
    while before != len(helpers):  # a helper of the file passes its own parameter on
        before, found = len(helpers), []
        for function in functions:
            parameters = [each.arg for each in (*function.args.args, *function.args.kwonlyargs)]
            for call in (each for each in ast.walk(function) if isinstance(each, ast.Call)):
                name = getattr(call.func, "id", getattr(call.func, "attr", ""))
                if name not in helpers or any(each.arg == "exact" for each in call.keywords):
                    continue
                if isinstance(call.func, ast.Attribute) and name in _REPLACING:
                    continue  # recipes.gen_aes_key asks for this size only
                at, keyword = helpers[name]
                size = next((each.value for each in call.keywords if each.arg == keyword), None)
                size = size or (call.args[at] if at < len(call.args) else None)
                if size is None:
                    continue
                if _names(size) & _listed_names(function, call):
                    found.append(f"{function.name}:{call.lineno}")
                elif not function.name.startswith("test_"):
                    for given in _names(size) & set(parameters):
                        offset = parameters[0] == "self"
                        helpers.setdefault(function.name, (parameters.index(given) - offset, given))
    return found


def test_a_test_of_a_list_of_sizes_keeps_each_of_them() -> None:
    """Else the case of a size that the token refuses passes with another one, and hides a fault."""
    found = {
        str(path.relative_to(_TESTCASES)): wrong
        for path in sorted(_TESTCASES.rglob("*.py"))
        if path.name != "_usable_sizes.py"
        and (wrong := _replaced_sizes(path.read_text(encoding="utf-8")))
    }
    assert found == {}


def test_the_search_for_replaced_sizes_finds_them() -> None:
    head = "from x._usable_sizes import gen_aes_key\n@pytest.mark.parametrize('bits', [128, 256])\n"
    assert _replaced_sizes(head + "def test_a(bits):\n    gen_aes_key(r, s, bits)\n")
    assert _replaced_sizes(head + "def test_a(bits):\n    gen_aes_key(r, s, bits=bits * 8)\n")
    assert _replaced_sizes(
        head
        + "def test_a(bits):\n    _make(bits)\ndef _make(n):\n    return gen_aes_key(r, s, n)\n"
    )
    assert _replaced_sizes(
        head.splitlines()[0] + "\ndef test_a():\n for n in SIZES:\n  gen_aes_key(r, s, n)\n"
    )
    assert _replaced_sizes(
        head.splitlines()[0] + "\ndef test_a():\n    [gen_aes_key(r, s, n) for n in SIZES]\n"
    )
    assert not _replaced_sizes(
        head + "def test_a(bits):\n    gen_aes_key(r, s, bits, exact=True)\n"
    )
    assert not _replaced_sizes(head + "def test_a(bits):\n    gen_aes_key(r, s, 256)\n")
    assert not _replaced_sizes(
        head.replace("_usable_sizes", "recipes")
        + "def test_a(bits):\n    gen_aes_key(r, s, bits)\n"
    )


def test_the_partner_of_a_key_is_on_the_same_curve(monkeypatch: pytest.MonkeyPatch) -> None:
    """The token refuses P-256 for derivation only, so the other pair would be on P-256."""
    names = {encode_named_curve_parameters(each): each for each in sizes.SIZES[EC]}
    made: list[str] = []

    def generate(_raw: Any, _sh: int, oid: bytes, *templates: Any, **_: Any) -> tuple[int, int]:
        refused = names[oid] == "secp256r1" and bool(templates[1])
        expect_rv(CKR_CURVE_NOT_SUPPORTED if refused else CKR_OK, CKR_OK, operation="C_Generate")
        made.append(names[oid])
        return 2 * len(made), 2 * len(made) + 1

    monkeypatch.setattr(_key_pairs, "gen_ec_keypair", generate)
    _public, private = _key_pairs.gen_nist_keypair(None, 1, None, {CKA_DERIVE: True})
    peer, _private = _key_pairs.gen_nist_keypair(None, 1, partner=private)
    _key_pairs.gen_nist_keypair(None, 1)
    assert made == ["secp384r1", "secp384r1", "secp256r1"]
    assert _ec_export.nist_curve(peer).size == 48


@pytest.mark.parametrize("key", [7, sizes.SizedKey(7, EC, "secp256r1"), CK_OBJECT_HANDLE(7)])
def test_a_key_of_unknown_size_is_an_error_of_the_test(key: Any) -> None:
    with pytest.raises(AssertionError, match="is not known"):
        sizes.rsa_len(key)
    with pytest.raises(AssertionError, match="does not know the size"):
        sizes.sized_like(7, 8)


def test_a_number_that_is_given_again_does_not_keep_the_old_size() -> None:
    """A module may give the handle of a destroyed key to the next one, here an imported one."""
    key = _Policy(2048, "sign").key(RSA, "sign", 2048)[1]
    again = int(key)
    with pytest.raises(AssertionError, match="is not known"):
        sizes.rsa_len(again)
    assert sizes.rsa_len(sizes.sized(RSA, 4096, again)) == 512
    assert sizes.rsa_len(key) == 384


class _LongKeysOnly:
    """A token with RSA-3072 only, whose private keys ask for the PIN again at each use."""

    def __init__(self, copy_keeps_the_flag: bool) -> None:
        self.key = rsa.generate_private_key(65537, 3072)
        self.flag = {1: True, 2: True, 3: copy_keeps_the_flag}
        self.active, self.login = 0, False

    def generate(self, _raw: Any, _sh: int, bits: int, **_: Any) -> tuple[int, int]:
        expect_rv(CKR_OK if bits == 3072 else CKR_KEY_SIZE_RANGE, CKR_OK, operation="C_Generate")
        return 1, 2

    def read(self, _rs: Any, key: int, _wanted: Any, **_: Any) -> dict[Any, Any]:
        numbers = self.key.public_key().public_numbers()
        return {
            CKA_ALWAYS_AUTHENTICATE: self.flag[key],
            CKA_MODULUS: numbers.n.to_bytes(384, "big"),
            CKA_PUBLIC_EXPONENT: b"\x01\x00\x01",
        }

    def context_login(self, *_: Any) -> int:
        self.login = True
        return int(CKR_OK)

    def C_SignInit(self, _sh: int, _mechanism: Any, key: int) -> int:  # noqa: N802
        self.active, self.login = int(key), False
        return int(CKR_OK)

    def C_Sign(self, _sh: int, data: Any, _n: int, out: Any, length: Any) -> int:  # noqa: N802
        if self.flag[self.active] and not self.login:
            return int(CKR_USER_NOT_LOGGED_IN)
        if length._obj.value < 384:
            return int(CKR_BUFFER_TOO_SMALL)
        out[:384] = self.key.sign(bytes(data), padding.PKCS1v15(), hashes.SHA256())
        length._obj.value = 384
        return int(CKR_OK)


@pytest.mark.parametrize("keeps", [False, True])
def test_the_copy_of_a_longer_key_is_judged_with_its_length(
    monkeypatch: pytest.MonkeyPatch, keeps: bool
) -> None:
    token = _LongKeysOnly(keeps)
    monkeypatch.setattr(_key_pairs.recipes, "gen_rsa_keypair", token.generate)
    monkeypatch.setattr(test_api_security, "read_qc3_attributes", token.read)
    monkeypatch.setattr(test_api_security, "_context_specific_login", token.context_login)
    monkeypatch.setattr(test_api_security, "get_pin_bytes", lambda _config: b"1234")
    monkeypatch.setattr(test_api_security, "copy_object", lambda *_: 3)
    monkeypatch.setattr(test_api_security, "destroy_quietly", lambda *_: None)
    rs = SimpleNamespace(raw=token, sh=7, has_mechanism=lambda _name: True)
    outcome = pytest.xfail.Exception if keeps else pytest.fail.Exception
    with pytest.raises(outcome) as end:
        test_api_security._run_copy_table_probe(rs, "always_authenticate", None)
    assert ("re-authentication bypass" in str(end.value)) is not keeps
