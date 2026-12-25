"""A token need not have the usual key size: the first one that it takes is used everywhere."""

from __future__ import annotations

import ctypes
import json
from functools import partial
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
    CKA_TOKEN,
    CKA_VALUE_LEN,
    CKK_AES,
    CKM_AES_KEY_GEN,
    CKM_ECDSA_SHA256,
    CKM_ECDSA_SHA384,
    CKM_ECDSA_SHA512,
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
)
from pkcs11_check.testcases import _ec_export, _key_pairs, _oaep, mechanism_helpers, test_buffers
from pkcs11_check.testcases import _usable_sizes as sizes
from pkcs11_check.testcases._probes import ckr_raw_buffer, output_length
from pkcs11_check.testcases._usable_sizes import AES, EC, ML_KEM, RSA, with_usable_size
from pkcs11_check.testcases.conftest import require_operational_aes_keygen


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


def _notes() -> list[str]:
    return [each.description for each in compliance.get_notes()]


@pytest.fixture(autouse=True)
def _clean() -> None:
    compliance.clear_notes()
    classification.clear()


def test_a_token_with_the_usual_size_sees_the_same_calls() -> None:
    token = _Token(256, 128, 192)
    assert with_usable_size(AES, 256, token.make) == (256, 1)
    assert with_usable_size(AES, 128, token.make) == (128, 2)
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
    assert with_usable_size(kind, usual, token.make)[0] == only
    assert token.asked == tried
    compliance.clear_notes()  # the next test
    assert sizes.expected_size(kind, usual) == only
    assert with_usable_size(kind, usual, token.make)[0] == only
    assert token.asked == [*tried, only]
    assert len(_notes()) == 1  # every test says so


def test_the_note_names_both_sizes_and_the_answer() -> None:
    with_usable_size(AES, 256, _Token(128).make)
    (text,) = _notes()
    assert "256 bits" in text and "128 bits" in text and "CKR_KEY_SIZE_RANGE" in text
    compliance.clear_notes()
    sets = sizes.SIZES[ML_KEM]
    with_usable_size(ML_KEM, sets[0], _Token(sets[1]).make)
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
    assert with_usable_size(AES, 256, _Token(128, rv=rv).make)[0] == 128


@pytest.mark.parametrize(
    "rv",
    [CKR_DEVICE_ERROR, CKR_GENERAL_ERROR, CKR_DEVICE_MEMORY, CKR_MECHANISM_INVALID, 0x1234567],
)
def test_a_fault_is_not_answered_with_another_size(rv: int) -> None:
    token = _Token(128, rv=rv)
    with pytest.raises(CkrAssertionError) as caught:
        with_usable_size(AES, 256, token.make)
    assert caught.value.rv == rv
    assert token.asked == [256]


def test_a_fault_with_another_size_is_reported() -> None:
    def make(size: int) -> int:
        rv = CKR_KEY_SIZE_RANGE if size == 256 else CKR_DEVICE_ERROR
        expect_rv(rv, CKR_OK, operation="C_GenerateKey")
        return 1

    with pytest.raises(CkrAssertionError) as caught:
        with_usable_size(AES, 256, make)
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
        with_usable_size(AES, 256, make, discard=thrown_away.append)
    assert caught.value.rv == rv
    assert asked == [256, 128, 256] and thrown_away == [2, 3]
    assert _notes() == [] and sizes.expected_size(AES, 256) == 256

    token = _Token(128, rv=rv)
    sizes.reset_usable_sizes()
    with_usable_size(AES, 256, token.make)
    with_usable_size(AES, 256, token.make)
    assert token.asked == [256, 128, 256, 128]


def test_an_operation_that_was_started_is_not_started_twice() -> None:
    asked = []

    def start(size: int) -> None:
        asked.append(size)
        expect_rv(CKR_FUNCTION_FAILED if size == 256 else CKR_OK, CKR_OK, operation="C_SignInit")

    with_usable_size(AES, 256, start, confirm=False)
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
        oaep, sealed = _oaep.oaep_encrypt(rs, 1, b"text")
        assert key.decrypt(sealed, oaep.padding) == b"text"
    confirmed = [CKM_SHA_1] if refused == CKR_FUNCTION_FAILED else []
    expected = [CKM_SHA_1, CKM_SHA256, *confirmed, CKM_SHA256] if refused else [CKM_SHA_1] * 2
    assert asked == [int(each) for each in expected]
    assert len(_notes()) == bool(refused)


def test_without_any_size_the_first_refusal_counts_and_is_not_asked_for_again() -> None:
    token = _Token(rv=CKR_TEMPLATE_INCONSISTENT)
    for tried in ([256, 128, 192], [256, 128, 192, 256]):
        with pytest.raises(CkrAssertionError) as caught:
            with_usable_size(AES, 256, token.make, asked="sensitive")
        assert caught.value.rv == CKR_TEMPLATE_INCONSISTENT and caught.value.__context__ is None
        assert token.asked == tried
    assert _notes() == []
    # Another template may be fine, so it is asked for with every size.
    token.has = (192,)
    assert with_usable_size(AES, 256, token.make, asked="ordinary")[0] == 192


def test_a_refused_template_is_not_taken_for_a_refused_size() -> None:
    """Once the size is known to work, its refusal is about something else."""
    token = _Token(256)
    with_usable_size(AES, 256, token.make)
    token.has = (128,)
    with pytest.raises(CkrAssertionError):
        with_usable_size(AES, 256, token.make)
    assert token.asked == [256, 256]


def test_the_known_size_tells_what_a_refusal_is_about() -> None:
    token = _Token(128)
    with_usable_size(AES, 128, token.make)
    token.has = ()
    with pytest.raises(CkrAssertionError):
        with_usable_size(AES, 256, token.make)
    assert token.asked == [128, 256, 128]  # 128 is known, so 192 would tell nothing


def test_every_test_with_another_size_rests_on_the_refusal() -> None:
    """If an earlier file got the usual size, each of these tests is wrong about the token."""
    token, seen = _Token(128), []
    for _ in range(3):
        notes: list[dict[str, str]] = []
        share_requests(notes.append)
        with_usable_size(AES, 256, token.make)
        seen.append({each[ASSUMED_NEW] for each in notes if ASSUMED_NEW in each})
    assert seen[0] and seen[0] == seen[1] == seen[2]


def test_a_size_that_works_after_all_is_used_again() -> None:
    token = _Token(128)
    with_usable_size(AES, 256, token.make)
    sizes.remember_size(AES, 256)
    token.has = (128, 256)
    assert with_usable_size(AES, 256, token.make)[0] == 256


def test_a_probe_process_starts_with_what_its_parent_knows() -> None:
    with_usable_size(AES, 256, _Token(128).make)
    given = json.loads(json.dumps(sizes.sizes_for_a_probe()))

    sizes.reset_usable_sizes()  # the child
    sizes.start_probe_with(given)
    token = _Token(128)
    assert with_usable_size(AES, 256, token.make)[0] == 128
    assert token.asked == [128]


def test_a_probe_tells_its_parent_what_it_found(capsys: pytest.CaptureFixture[str]) -> None:
    sizes.start_probe_with(None)
    sizes.with_usable_size(ML_KEM, sizes.SIZES[ML_KEM][0], _Token(sizes.SIZES[ML_KEM][1]).make)
    printed = capsys.readouterr().out + "OK:probe\n"

    sizes.reset_usable_sizes()  # the parent
    compliance.clear_notes()
    assert sizes.take_sizes_of_probe(printed) == "OK:probe\n"
    assert sizes.expected_size(ML_KEM, sizes.SIZES[ML_KEM][0]) == sizes.SIZES[ML_KEM][1]
    assert len(_notes()) == 1


def test_a_normal_token_gives_a_probe_nothing_new() -> None:
    with_usable_size(AES, 256, _Token(256).make)
    assert sizes.sizes_for_a_probe() == {}


@pytest.mark.parametrize("unit", [1, 8])
def test_the_range_of_the_generator_is_a_hint(monkeypatch: pytest.MonkeyPatch, unit: int) -> None:
    told = {"min_key_size": 3072 // unit, "max_key_size": 4096 // unit}
    monkeypatch.setattr(sizes.recipes, "get_mechanism_info", lambda *_args: told)
    session: Any = type("Session", (), {"raw": None, "slot_id": 0})
    assert sizes.normal_size(session, RSA) == 3072
    with_usable_size(RSA, 2048, _Token(4096).make)  # what the token did counts more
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
    assert sizes.aes_len(128) == 16
    sizes.gen_aes_key(None, 1, 128, {})
    assert token.asked == [128, 256]
    assert (sizes.aes_len(128), sizes.aes_len(256)) == (32, 32)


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
    assert set(token.asked) == {2048} and sizes.rsa_len() == 256
    _key_pairs.gen_rsa_keypair(None, 1, 2048, needs)
    assert token.asked[-1] == 3072 and sizes.rsa_len() == 384


def test_a_pair_of_another_parameter_set(monkeypatch: pytest.MonkeyPatch) -> None:
    token = _Token(CKP_ML_KEM_1024, rv=CKR_PARAMETER_SET_NOT_SUPPORTED)

    def generate(_raw: Any, _sh: int, _mechanism: int, **given: Any) -> tuple[int, int]:
        (parameter_set,) = given["pub_base"]
        return token.make(parameter_set.storage.value), 9

    monkeypatch.setattr(sizes.recipes, "gen_keypair", generate)
    assert sizes.ml_kem_ciphertext_len() == 1088
    _key_pairs.gen_pqc_keypair(None, 1, CKM_ML_KEM_KEY_PAIR_GEN, CKP_ML_KEM_768, {}, {})
    assert token.asked == [CKP_ML_KEM_768, CKP_ML_KEM_1024]
    assert sizes.ml_kem_ciphertext_len() == 1568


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

    assert sizes.ask_with_usable_size(AES, 256, ask) == (CKR_OK, 7)

    def make(bits: int) -> int:
        expect_rv(ask(bits)[0], CKR_OK)
        return 7

    sizes.reset_usable_sizes()
    assert with_usable_size(AES, 256, make) == (128, 7)


def test_another_value_of_an_attribute_is_another_request() -> None:
    """After a refusal with every size only the same request is not tried with all of them."""
    token = _AesOnly(0)
    for value in (True, True, False):
        rv, key = sizes.ask_for_aes_key(token, 1, 256, attr_bool(CKA_TOKEN, value))
        assert (rv, key) == (CKR_KEY_SIZE_RANGE, 0)
    assert token.asked == [256, 128, 192] + [256] + [256, 128, 192]


def test_a_caller_that_judges_the_answer_gets_the_first_refusal() -> None:
    answers = {256: CKR_KEY_SIZE_RANGE, 128: CKR_ARGUMENTS_BAD, 192: CKR_TEMPLATE_INCONSISTENT}
    rv, made = sizes.ask_with_usable_size(AES, 256, lambda bits: (int(answers[bits]), 0))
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
    _key_pairs.gen_nist_keypair(None, 1)
    assert token.asked[-1] == name
    curve = _ec_export.nist_curve()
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
    with_usable_size(RSA, 2048, _Token(3072).make)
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
        with_usable_size(RSA, 2048, _Token(3072).make)
        return 8, 9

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
    assert _oaep.oaep_for(SimpleNamespace(raw=None, sh=1), 1).packed.params.hashAlg == CKM_SHA256


def test_a_token_that_encrypts_nothing_keeps_the_usual_hash(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def encrypt(*_args: Any, **_kwargs: Any) -> bytes:
        raise CkrAssertionError("no", int(CKR_GENERAL_ERROR), "C_EncryptInit")

    monkeypatch.setattr(_oaep, "encrypt_single", encrypt)
    assert _oaep.oaep_for(SimpleNamespace(raw=None, sh=1), 1).packed.params.hashAlg == CKM_SHA_1


def test_only_the_oaep_parameter_of_a_mechanism_is_replaced() -> None:
    seen: list[Any] = []
    assert _oaep.with_usable_param(int(CKM_AES_KEY_GEN), None, seen.append)[0] is None
    param, _ = _oaep.with_usable_param(
        int(CKM_RSA_PKCS_OAEP), None, lambda each: _refusing_sha1(mech_param=each)
    )
    assert seen == [None] and param is not None and param.params.hashAlg == CKM_SHA256
