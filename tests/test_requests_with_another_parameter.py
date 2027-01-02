"""A module that refuses another hash or KDF does not contradict what it accepted before."""

from __future__ import annotations

from collections.abc import Callable, Iterator
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from pkcs11_check.raw import known_state, recipes, rv
from pkcs11_check.raw import types_std as ck
from pkcs11_check.raw.pack import PackedMechanism, mech_simple
from pkcs11_check.raw.pack_mechanisms import (
    mech_ecdh,
    mech_ecdh_aes_kw,
    mech_gcm,
    mech_hkdf,
    mech_ike2_prf_plus_derive,
    mech_oaep,
    mech_pss,
    mech_rsa_aes_key_wrap,
    mech_ssl3_master_key_derive,
    mech_tls12_master_key_derive,
    mech_tls_kdf,
)
from pkcs11_check.testcases import _generated_key
from pkcs11_check.testcases._known_answers import hkdf_base_key
from pkcs11_check.testcases.test_sp800_108_kdf import _build_counter_kdf_mech
from tests.test_run_memory import _accepted_before, _another_process, _contradicts, _init

KEY = (int(ck.CKK_GENERIC_SECRET), None, None, 256, None, True)
RANDOM = bytes(range(32))
Make = Callable[[], PackedMechanism]


@pytest.fixture(autouse=True)
def _clean() -> Iterator[None]:
    yield
    _another_process(None)


def _ask(function: str, code: int, mech: PackedMechanism, writes: Any = None) -> Any:
    """Ask for a key with ``mech``; return the error of a refusal."""
    known_state.key_facts[7] = KEY

    def answer(*_args: Any) -> int:
        if writes is not None:
            writes(mech)
        return int(code)

    raw: Any = SimpleNamespace(**{function: answer})
    attrs = {ck.CKA_KEY_TYPE: ck.CKK_GENERIC_SECRET, ck.CKA_VALUE_LEN: 32}
    try:
        if function == "C_DeriveKey":
            recipes.derive_key(raw, 1, 7, mech.ck.mechanism, attrs, mech_param=mech)
        elif function == "C_UnwrapKey":
            recipes.unwrap_key(raw, 1, 7, bytes(256), mech.ck.mechanism, attrs, mech_param=mech)
        else:
            recipes.gen_secret_key(raw, 1, mech, attrs)
    except rv.CkrAssertionError as exc:
        return exc
    return None


def _hkdf(hash_mech: int = ck.CKM_SHA256, **more: Any) -> PackedMechanism:
    return mech_hkdf(ck.CKM_HKDF_DERIVE, hash_mech=hash_mech, **more)


def _ecdh(kdf: int) -> PackedMechanism:
    return mech_ecdh(ck.CKM_ECDH1_DERIVE, kdf=kdf, public_data=b"\4" + RANDOM * 2)


def _sp800_108(prf: int) -> PackedMechanism:
    mech = _build_counter_kdf_mech()
    mech.params.prfType = prf
    return mech


def _pbkdf2(prf: int) -> PackedMechanism:
    from pkcs11_check.testcases.mechanism_helpers import _pbkdf2_keygen_mechanism

    mech = _pbkdf2_keygen_mechanism()
    mech.params.prf = prf
    return mech


_DERIVE, _UNWRAP, _GENERATE = "C_DeriveKey", "C_UnwrapKey", "C_GenerateKey"
_TLS12 = {"client_random": RANDOM, "server_random": RANDOM}
_OTHER: dict[str, tuple[str, Make, Make]] = {
    "hkdf-hash": (_DERIVE, _hkdf, lambda: _hkdf(ck.CKM_SHA_1)),
    "hkdf-stage": (_DERIVE, lambda: _hkdf(extract=False), lambda: _hkdf(expand=False)),
    "hkdf-salt-key": (_DERIVE, _hkdf, lambda: _hkdf(salt_type=4, salt_key=9)),
    "ecdh-kdf": (_DERIVE, lambda: _ecdh(ck.CKD_NULL), lambda: _ecdh(ck.CKD_SHA512_KDF)),
    "sp800-108-prf": (
        _DERIVE,
        lambda: _sp800_108(ck.CKM_SHA256_HMAC),
        lambda: _sp800_108(ck.CKM_AES_CMAC),
    ),
    "ike2-prf": (
        _DERIVE,
        lambda: mech_ike2_prf_plus_derive(
            ck.CKM_IKE2_PRF_PLUS_DERIVE, prf_mechanism=ck.CKM_SHA256_HMAC, seed_data=b"x"
        ),
        lambda: mech_ike2_prf_plus_derive(
            ck.CKM_IKE2_PRF_PLUS_DERIVE, prf_mechanism=ck.CKM_SHA512_HMAC, seed_data=b"x"
        ),
    ),
    "tls12-hash": (
        _DERIVE,
        lambda: mech_tls12_master_key_derive(
            ck.CKM_TLS12_MASTER_KEY_DERIVE, hash_mech=ck.CKM_SHA256, **_TLS12
        ),
        lambda: mech_tls12_master_key_derive(
            ck.CKM_TLS12_MASTER_KEY_DERIVE, hash_mech=ck.CKM_SHA512, **_TLS12
        ),
    ),
    "tls-kdf-prf": (
        _DERIVE,
        lambda: mech_tls_kdf(ck.CKM_TLS_KDF, ck.CKM_SHA256, b"l", RANDOM, RANDOM),
        lambda: mech_tls_kdf(ck.CKM_TLS_KDF, ck.CKM_SHA512, b"l", RANDOM, RANDOM),
    ),
    "rsa-aes-wrap-hash": (
        _UNWRAP,
        lambda: mech_rsa_aes_key_wrap(256, "sha1"),
        lambda: mech_rsa_aes_key_wrap(256, "sha256"),
    ),
    "oaep-hash": (
        _UNWRAP,
        lambda: mech_oaep(ck.CKM_RSA_PKCS_OAEP, hash_mech=ck.CKM_SHA_1, mgf=ck.CKG_MGF1_SHA1),
        lambda: mech_oaep(ck.CKM_RSA_PKCS_OAEP, hash_mech=ck.CKM_SHA256, mgf=ck.CKG_MGF1_SHA256),
    ),
    "ecdh-aes-wrap-kdf": (
        _UNWRAP,
        lambda: mech_ecdh_aes_kw(ck.CKM_ECDH_AES_KEY_WRAP, aes_key_bits=256, kdf=ck.CKD_SHA256_KDF),
        lambda: mech_ecdh_aes_kw(ck.CKM_ECDH_AES_KEY_WRAP, aes_key_bits=256, kdf=ck.CKD_SHA512_KDF),
    ),
    "pbkdf2-prf": (_GENERATE, lambda: _pbkdf2(1), lambda: _pbkdf2(4)),
}
_CODES = [ck.CKR_MECHANISM_PARAM_INVALID, ck.CKR_ARGUMENTS_BAD, ck.CKR_FUNCTION_FAILED]


@pytest.mark.parametrize("code", _CODES, ids=rv.ckr_name)
@pytest.mark.parametrize("another_file", [False, True], ids=["one-file", "two-files"])
@pytest.mark.parametrize("name", _OTHER)
def test_another_parameter_is_another_request(
    tmp_path: Path, name: str, another_file: bool, code: int
) -> None:
    function, one, other = _OTHER[name]
    _another_process(tmp_path)
    assert _ask(function, ck.CKR_OK, one()) is None
    if another_file:
        _another_process(tmp_path)
    refusal = _ask(function, code, other())
    assert not _accepted_before(tmp_path, refusal)
    assert not _contradicts(tmp_path, refusal)


@pytest.mark.parametrize("another_file", [False, True], ids=["one-file", "two-files"])
@pytest.mark.parametrize("name", _OTHER)
def test_the_same_parameter_is_still_the_same_request(
    tmp_path: Path, name: str, another_file: bool
) -> None:
    function, one, _other = _OTHER[name]
    _another_process(tmp_path)
    assert _ask(function, ck.CKR_OK, one()) is None
    if another_file:
        _another_process(tmp_path)
    refusal = _ask(function, ck.CKR_FUNCTION_FAILED, one())
    assert _accepted_before(tmp_path, refusal)
    assert _contradicts(tmp_path, refusal)


def test_a_base_key_for_one_hash_may_be_refused_for_another(tmp_path: Path) -> None:
    """A strict module takes 20 bytes with SHA-1 and refuses them with SHA-256: a skip (#670)."""
    _another_process(tmp_path)
    assert _ask("C_DeriveKey", ck.CKR_OK, _hkdf(ck.CKM_SHA_1)) is None
    refusal = _ask("C_DeriveKey", ck.CKR_KEY_SIZE_RANGE, _hkdf(ck.CKM_SHA256))
    with (
        pytest.raises(pytest.skip.Exception, match="a base key of 20 bytes"),
        hkdf_base_key(20, 32),
    ):
        raise refusal


def test_what_the_module_writes_is_no_part_of_the_request(tmp_path: Path) -> None:
    """The derivation of an SSL3 master key returns a version inside the parameter."""

    def mech() -> PackedMechanism:
        return mech_ssl3_master_key_derive(
            ck.CKM_SSL3_MASTER_KEY_DERIVE, client_random=RANDOM, server_random=RANDOM
        )

    def write_version(sent: PackedMechanism) -> None:
        ck.CK_VERSION.from_address(sent.params.pVersion).major = 3

    _another_process(tmp_path)
    assert _ask(_DERIVE, ck.CKR_OK, mech(), write_version) is None
    assert _contradicts(tmp_path, _ask(_DERIVE, ck.CKR_FUNCTION_FAILED, mech()))


def test_every_way_to_generate_a_key_describes_it_alike(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    requests: list[object] = []
    monkeypatch.setattr(
        _generated_key, "expect_rv", lambda _rv, *_a, request, **_k: requests.append(request)
    )
    raw: Any = SimpleNamespace(C_GenerateKey=lambda *_a: int(ck.CKR_OK))
    monkeypatch.setattr(_generated_key, "told_attribute", lambda *_a: 32)
    _generated_key._generate(raw, 1, ck.CKK_AES, 32, {})
    attrs = {ck.CKA_KEY_TYPE: ck.CKK_AES, ck.CKA_VALUE_LEN: 32}
    asked = recipes.describe_call("C_GenerateKey", mech_simple(ck.CKM_AES_KEY_GEN), attrs)
    assert requests == [asked]


_STARTS: dict[str, tuple[str, Make, Make]] = {
    "oaep-hash": ("C_EncryptInit", *_OTHER["oaep-hash"][1:]),
    "pss-hash": (
        "C_SignInit",
        lambda: mech_pss(
            ck.CKM_RSA_PKCS_PSS, hash_mech=ck.CKM_SHA256, mgf=ck.CKG_MGF1_SHA256, salt_len=32
        ),
        lambda: mech_pss(
            ck.CKM_RSA_PKCS_PSS, hash_mech=ck.CKM_SHA512, mgf=ck.CKG_MGF1_SHA512, salt_len=64
        ),
    ),
    "gcm-tag": (
        "C_EncryptInit",
        lambda: mech_gcm(ck.CKM_AES_GCM, bytes(12), tag_bits=128),
        lambda: mech_gcm(ck.CKM_AES_GCM, bytes(12), tag_bits=32),
    ),
}


@pytest.mark.parametrize("code", [ck.CKR_ARGUMENTS_BAD, ck.CKR_KEY_SIZE_RANGE], ids=rv.ckr_name)
@pytest.mark.parametrize("another_file", [False, True], ids=["one-file", "two-files"])
@pytest.mark.parametrize("name", _STARTS)
def test_so_it_is_for_the_start_of_an_operation(
    tmp_path: Path, name: str, another_file: bool, code: int
) -> None:
    function, one, other = _STARTS[name]
    _another_process(tmp_path)
    assert _init(ck.CKR_OK, one(), KEY, function) is None
    if another_file:
        _another_process(tmp_path)
    assert not _accepted_before(tmp_path, _init(code, other(), KEY, function))
    assert _accepted_before(tmp_path, _init(code, one(), KEY, function))


def test_no_address_is_described() -> None:
    """Otherwise two equal requests with pointers inside an array would never be equal."""
    one, two = _sp800_108(ck.CKM_SHA256_HMAC), _sp800_108(ck.CKM_SHA256_HMAC)
    assert one.describe() == two.describe()
    assert one.choices() == two.choices()
