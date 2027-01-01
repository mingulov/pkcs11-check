"""Optional parameters of derivations, with a correct module and with one that has a fault."""

from __future__ import annotations

import hashlib
import hmac
from collections.abc import Iterator
from ctypes import c_ulong, string_at
from types import SimpleNamespace
from typing import Any

import pytest
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from pkcs11_check import classification
from pkcs11_check.raw import types_std as ck
from pkcs11_check.raw.rv import CkrAssertionError
from pkcs11_check.testcases import test_ec_known_answers as ecdh
from pkcs11_check.testcases import test_kdf_known_answers as kdf
from tests._scripted_objects import Attributes, ObjectStore, parse, session, through_the_call_layer

_VALUE, _LENGTH = int(ck.CKA_VALUE), int(ck.CKA_VALUE_LEN)
_MAC = {int(ck.CKM_SHA256_HMAC): "sha256", int(ck.CKM_SHA512_HMAC): "sha512"}
_BLAKE2B = {int(number): int(str(number).split("_")[2]) // 8 for number in ecdh.WITHOUT_SHARED_DATA}
_FAIL, _XFAIL, _SKIP = pytest.fail.Exception, pytest.xfail.Exception, pytest.skip.Exception


@pytest.fixture(autouse=True)
def _clean() -> Iterator[None]:
    classification.clear()
    yield
    classification.clear()


class _RefusedError(Exception):
    """With the code that C_DeriveKey gives."""


class _Module(ObjectStore):
    def C_DeriveKey(  # noqa: N802
        self, _sh: int, mechanism: Any, base: int, template: Any, count: int, out: Any
    ) -> int:
        wanted = parse(template, count)
        size = c_ulong.from_buffer_copy(wanted.pop(_LENGTH)).value
        derive = {
            ck.CKM_HKDF_DERIVE: self._hkdf,
            ck.CKM_IKE_PRF_DERIVE: self._rekey,
            ck.CKM_IKE2_PRF_PLUS_DERIVE: self._prf_plus,
            ck.CKM_ECDH1_DERIVE: self._ecdh,
        }[mechanism._obj.mechanism]
        try:
            value = derive(mechanism._obj.pParameter, self.objects[base][_VALUE], size)
        except _RefusedError as exc:
            return int(exc.args[0])
        made: Attributes = {**wanted, _VALUE: value}
        return self.add(made, out, "C_DeriveKey")

    def _second(self, handle: int) -> bytes:
        if handle in self.objects:
            return self.objects[handle][_VALUE]
        if self.fault == "takes no key for a key":
            return b""
        raise _RefusedError(ck.CKR_KEY_HANDLE_INVALID)

    def _hkdf(self, at: int, base: bytes, size: int) -> bytes:
        params = ck.CK_HKDF_PARAMS.from_address(at)
        algorithm = {int(number): each for number, each in kdf.HKDF_HASHES.values()}[
            params.prfHashMechanism
        ]
        other = params.prfHashMechanism != ck.CKM_SHA256
        if other and self.fault in ("one hash", "one hash, no mechanism"):
            no_mechanism = self.fault.endswith("no mechanism")
            raise _RefusedError(
                ck.CKR_MECHANISM_INVALID if no_mechanism else ck.CKR_MECHANISM_PARAM_INVALID
            )
        if self.fault == "SHA-2 for SHA-3" and isinstance(algorithm, hashes.SHA3_256):
            algorithm = hashes.SHA256()
        if params.ulSaltType == ck.CKF_HKDF_SALT_KEY:
            if self.fault == "no salt key":
                raise _RefusedError(ck.CKR_ARGUMENTS_BAD)
            salt = self._second(params.hSaltKey)
            salt = b"" if self.fault == "forgets the salt key" else salt
        else:
            salt = string_at(params.pSalt, params.ulSaltLen)
        return HKDF(algorithm, size, salt, string_at(params.pInfo, params.ulInfoLen)).derive(base)

    def _rekey(self, at: int, base: bytes, size: int) -> bytes:
        params = ck.CK_IKE_PRF_DERIVE_PARAMS.from_address(at)
        assert params.bRekey
        nonces = string_at(params.pNi, params.ulNiLen) + string_at(params.pNr, params.ulNrLen)
        return hmac.digest(base, self._second(params.hNewKey) + nonces, "sha256")[:size]

    def _prf_plus(self, at: int, base: bytes, size: int) -> bytes:
        params = ck.CK_IKE2_PRF_PLUS_DERIVE_PARAMS.from_address(at)
        if self.fault == "no seed key":
            raise _RefusedError(ck.CKR_ARGUMENTS_BAD)
        data = string_at(params.pSeedData, params.ulSeedDataLen) if params.ulSeedDataLen else b""
        seed = self._second(params.hSeedKey)
        parts = {"forgets the seed key": data, "data first": data + seed}
        seed = parts.get(self.fault, seed + data)
        block = made = b""
        for number in range(1, 256):
            block = hmac.digest(base, block + seed + bytes([number]), _MAC[params.prfMechanism])
            made += block
        return made[:size]

    def _ecdh(self, at: int, _base: bytes, size: int) -> bytes:
        params = ck.CK_ECDH1_DERIVE_PARAMS.from_address(at)
        assert not params.pSharedData and not params.ulSharedDataLen
        secret = bytes.fromhex(ecdh.RFC5903["secp256r1"][2])
        length = _BLAKE2B[params.kdf]
        made = b""
        for number in range(1, 9):
            counter = number.to_bytes(4, "big")
            parts = secret + counter if self.fault == "X9.63" else counter + secret
            if self.fault == "cuts the hash":  # BLAKE2b has the length in its first block
                made += hashlib.blake2b(parts).digest()[:length]
            else:
                made += hashlib.blake2b(parts, digest_size=length).digest()
        return made[:size]


def _hkdf(name: str) -> Any:
    return lambda rs: kdf.test_hkdf_with_each_hash_and_a_salt_key(rs, name)


def _seed(name: str, data: bytes) -> Any:
    return lambda rs: kdf.test_ike2_prf_plus_with_a_seed_key(rs, name, data)


def _absent(mechanism: Any, flag: str, handle: str) -> Any:
    return lambda rs: kdf.test_ike_with_a_second_key_that_is_not_there(rs, mechanism, flag, handle)


def _blake2b(number: int) -> Any:
    function = ecdh.WITHOUT_SHARED_DATA[number]
    config = SimpleNamespace()
    return lambda rs: ecdh.test_ecdh_with_a_key_derivation_function(
        rs, config, "3.2", number, function, None
    )


_TESTS: dict[str, Any] = {
    **{f"HKDF {name}": _hkdf(name) for name in kdf.HKDF_HASHES},
    "seed key": _seed("SHA2-256", b""),
    "seed key and data": _seed("SHA2-512", b"data"),
    **{
        f"{flag} {handle}": _absent(mechanism, flag, handle)
        for mechanism, flag in (
            (ck.CKM_IKE_PRF_DERIVE, "bRekey"),
            (ck.CKM_IKE2_PRF_PLUS_DERIVE, "bHasSeedKey"),
        )
        for handle in ("no-handle", "destroyed-key")
    },
    **{str(number): _blake2b(number) for number in ecdh.WITHOUT_SHARED_DATA},
}


def _run(monkeypatch: pytest.MonkeyPatch, fault: str, name: str) -> None:
    module = _Module(fault)

    def provide(rs: Any, _config: Any, **more: Any) -> int:
        out = ck.CK_ULONG()
        module.add({_VALUE: more["value"]}, SimpleNamespace(_obj=out), "C_CreateObject")
        return int(out.value)

    monkeypatch.setattr(ecdh, "provision_ec_private_key", provide)
    rs = session(through_the_call_layer(module))
    try:
        _TESTS[name](rs)
    finally:
        assert not module.objects


@pytest.mark.parametrize("name", _TESTS)
def test_a_correct_module_passes(monkeypatch: pytest.MonkeyPatch, name: str) -> None:
    _run(monkeypatch, "", name)
    assert classification.get_records() == []


@pytest.mark.parametrize(
    ("fault", "name", "reason"),
    [
        ("forgets the salt key", "HKDF SHA2-384", "wrong_result"),
        ("SHA-2 for SHA-3", "HKDF SHA3-256", "wrong_result"),
        ("forgets the seed key", "seed key and data", "wrong_result"),
        ("data first", "seed key and data", "wrong_result"),
        *(
            ("takes no key for a key", f"{flag} {handle}", "accepted_invalid")
            for flag in ("bRekey", "bHasSeedKey")
            for handle in ("no-handle", "destroyed-key")
        ),
        ("X9.63", "CKD_BLAKE2B_256_KDF", "wrong_result"),
        ("cuts the hash", "CKD_BLAKE2B_160_KDF", "wrong_result"),
    ],
)
def test_a_fault_is_found(
    monkeypatch: pytest.MonkeyPatch, fault: str, name: str, reason: str
) -> None:
    with pytest.raises(_FAIL):
        _run(monkeypatch, fault, name)
    assert classification.get_records()[-1].reason == reason


@pytest.mark.parametrize(
    ("fault", "name", "words"),
    [
        ("one hash", "HKDF SHA3-224", "SHA3-224 for CKM_HKDF_DERIVE: CKR_MECHANISM_PARAM_INVALID"),
        ("one hash, no mechanism", "HKDF SHA3-224", "SHA3-224 .*: CKR_MECHANISM_INVALID"),
        ("no salt key", "HKDF SHA2-256", "a salt key .* with SHA2-256 .*: CKR_ARGUMENTS_BAD"),
        ("no seed key", "seed key", "a seed key with SHA2-256 .*: CKR_ARGUMENTS_BAD"),
    ],
)
def test_a_value_that_the_token_need_not_take_is_a_named_skip(
    monkeypatch: pytest.MonkeyPatch, fault: str, name: str, words: str
) -> None:
    with pytest.raises(_SKIP, match=f"the token does not take {words}"):
        _run(monkeypatch, fault, name)
    assert classification.get_records() == []


def test_the_mechanism_may_have_worked_with_another_hash(monkeypatch: pytest.MonkeyPatch) -> None:
    """CKR_MECHANISM_INVALID is then about the hash, and for a function CKD_* it is not."""
    fault = "one hash, no mechanism"
    _run(monkeypatch, fault, "HKDF SHA2-256")
    with pytest.raises(_SKIP, match="SHA3-224 .*: CKR_MECHANISM_INVALID"):
        _run(monkeypatch, fault, "HKDF SHA3-224")
    assert classification.get_records() == []

    def refused(*_: Any) -> bytes:
        raise _RefusedError(ck.CKR_MECHANISM_INVALID)

    monkeypatch.setattr(_Module, "_ecdh", refused)
    with pytest.raises(_XFAIL, match="CKD_BLAKE2B_256_KDF is refused: CKR_MECHANISM_INVALID"):
        _run(monkeypatch, "", "CKD_BLAKE2B_256_KDF")


def test_another_code_for_a_value_is_told(monkeypatch: pytest.MonkeyPatch) -> None:
    def refused(*_: Any) -> bytes:
        raise _RefusedError(ck.CKR_FUNCTION_FAILED)

    monkeypatch.setattr(_Module, "_hkdf", refused)
    with pytest.raises(_XFAIL, match="CKR_FUNCTION_FAILED"):
        _run(monkeypatch, "", "HKDF SHA3-512")
    monkeypatch.setattr(_Module, "_prf_plus", refused)
    with pytest.raises(CkrAssertionError, match="CKR_FUNCTION_FAILED"):
        _run(monkeypatch, "", "seed key")
