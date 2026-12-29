"""ECDH and RSA with the KEM functions, and an output buffer that is too small.

The module is in software and holds real keys, so the host side of the tests is real too.
"""

from __future__ import annotations

import ctypes
from collections.abc import Generator
from typing import Any

import pytest
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa

from pkcs11_check import classification as C  # noqa: N812
from pkcs11_check.raw.types_std import (
    CK_ECDH1_DERIVE_PARAMS,
    CK_RSA_PKCS_OAEP_PARAMS,
    CKA_DECAPSULATE,
    CKA_EC_PARAMS,
    CKA_EC_POINT,
    CKA_ENCAPSULATE,
    CKA_MODULUS,
    CKA_PUBLIC_EXPONENT,
    CKA_SENSITIVE,
    CKA_VALUE,
    CKA_VALUE_LEN,
    CKM_EC_KEY_PAIR_GEN,
    CKM_ECDH1_DERIVE,
    CKM_RSA_PKCS,
    CKM_SHA_1,
    CKR_BUFFER_TOO_SMALL,
    CKR_ENCRYPTED_DATA_INVALID,
    CKR_FUNCTION_FAILED,
    CKR_KEY_FUNCTION_NOT_PERMITTED,
    CKR_MECHANISM_PARAM_INVALID,
    CKR_OK,
    CKR_OPERATION_NOT_VALIDATED,
    CKR_TEMPLATE_INCONSISTENT,
    CKR_VENDOR_DEFINED,
    CKR_WRAPPED_KEY_INVALID,
)
from pkcs11_check.testcases import test_kem
from tests._fake_token import FakeToken, decode_template
from tests._skip_assert import assert_skips
from tests.test_genuine_data import refusal

_TESTS = test_kem.TestClassicalKEMWithAnotherImplementation()
_KEMS = {kem.name: kem for kem in test_kem._CLASSICAL_KEMS}
_BY_NAME = pytest.mark.parametrize("name", list(_KEMS))
_TRUE = b"\x01"
_RSA_KEY = rsa.generate_private_key(public_exponent=65537, key_size=2048)
_CURVE = ec.SECP256R1()


@pytest.fixture(autouse=True)
def _clear_classifications() -> Generator[None, None, None]:
    C.clear()
    yield
    C.clear()


def _raw(key: ec.EllipticCurvePublicKey) -> bytes:
    return key.public_bytes(
        serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint
    )


class _KemToken(FakeToken):
    """Has only the ``offered`` mechanisms, with both KEM flags."""

    def __init__(self, *bugs: str, offered: str = "ECDH1_DERIVE") -> None:
        super().__init__(*bugs)
        self.offered = offered
        self.key: Any = None
        self.asked: list[int] = []

    def has_mechanism(self, name: str) -> bool:
        pairs = ("EC_KEY_PAIR_GEN", "RSA_PKCS_KEY_PAIR_GEN")
        return name.removeprefix("CKM_") in (self.offered, *pairs)

    def C_CreateObject(self, _sh: int, tmpl: Any, count: int, out: Any) -> int:  # noqa: N802
        return self._store(dict(decode_template(tmpl, count)), out)

    def C_GenerateKeyPair(  # noqa: N802
        self, _sh: int, mech: Any, tmpl: Any, count: int, tmpl2: Any, count2: int, *out: Any
    ) -> int:
        public = dict(decode_template(tmpl, count))
        if mech._obj.mechanism == CKM_EC_KEY_PAIR_GEN:
            self.key = ec.generate_private_key(_CURVE)
            point = _raw(self.key.public_key())
            public[int(CKA_EC_POINT)] = bytes([4, len(point)]) + point
        else:
            self.key = _RSA_KEY
            public[int(CKA_MODULUS)] = _RSA_KEY.public_key().public_numbers().n.to_bytes(256, "big")
            public[int(CKA_PUBLIC_EXPONENT)] = b"\x01\x00\x01"
        self._store(public, out[0])
        return self._store(dict(decode_template(tmpl2, count2)), out[1])

    def _valid(self, mech: Any, key: int, usage: int) -> int:
        if self.objects[key].get(int(usage)) != _TRUE:
            return int(CKR_KEY_FUNCTION_NOT_PERMITTED)
        if mech._obj.mechanism == CKM_ECDH1_DERIVE:
            kind = ctypes.POINTER(CK_ECDH1_DERIVE_PARAMS)
            params = ctypes.cast(mech._obj.pParameter, kind).contents
            if params.pPublicData or params.ulPublicDataLen:
                return int(CKR_MECHANISM_PARAM_INVALID)
        return int(CKR_OK)

    @staticmethod
    def _scheme(mech: Any) -> Any:
        if mech._obj.mechanism == CKM_RSA_PKCS:
            return padding.PKCS1v15()
        return test_kem._OAEP

    def _secret_key(self, tmpl: Any, count: int, secret: bytes, out: Any) -> int:
        if "another_secret" in self.bugs:
            secret = secret[::-1]
        attrs = {**dict(decode_template(tmpl, count)), int(CKA_VALUE): secret}
        if "hides_values" in self.bugs:
            attrs[int(CKA_SENSITIVE)] = _TRUE
        return self._store(attrs, out)

    def C_EncapsulateKey(  # noqa: N802
        self, _sh: int, mech: Any, public: int, tmpl: Any, count: int, out: Any, *more: Any
    ) -> int:
        length, handle = more
        rv = self._valid(mech, public, CKA_ENCAPSULATE)
        if rv != CKR_OK:
            return rv
        attrs = self.objects[public]
        if int(CKA_EC_PARAMS) in attrs:
            peer = ec.EllipticCurvePublicKey.from_encoded_point(
                _CURVE, attrs[int(CKA_EC_POINT)][2:]
            )
            key = ec.generate_private_key(_CURVE)
            secret, ciphertext = key.exchange(ec.ECDH(), peer), _raw(key.public_key())
            if "compressed_point" in self.bugs:
                ciphertext = key.public_key().public_bytes(
                    serialization.Encoding.X962, serialization.PublicFormat.CompressedPoint
                )
            if "der_point" in self.bugs:
                ciphertext = bytes([4, len(ciphertext)]) + ciphertext
        else:
            modulus = int.from_bytes(attrs[int(CKA_MODULUS)], "big")
            secret = bytes(range(32))
            ciphertext = (
                rsa.RSAPublicNumbers(65537, modulus)
                .public_key()
                .encrypt(secret, self._scheme(mech))
            )
        if "no_ciphertext" in self.bugs:
            ciphertext = bytes(len(ciphertext))
        room, length._obj.value = length._obj.value, len(ciphertext)
        self.asked.append(room if out else 0)
        if not out:
            return int(CKR_BUFFER_TOO_SMALL)
        if room < len(ciphertext):
            if "writes_past" in self.bugs:
                ctypes.memmove(out, ciphertext, len(ciphertext))
            if "asks_for_too_little" in self.bugs:
                length._obj.value = room
            if "vendor_code" in self.bugs:
                return int(CKR_VENDOR_DEFINED) + 5
            if "other_code" in self.bugs:
                return int(CKR_FUNCTION_FAILED)
            if "cuts_off" not in self.bugs:
                return int(CKR_BUFFER_TOO_SMALL)
            ciphertext = ciphertext[:room]
            length._obj.value = room
        ctypes.memmove(out, ciphertext, len(ciphertext))
        return self._secret_key(tmpl, count, secret, handle)

    def C_DecapsulateKey(  # noqa: N802
        self, _sh: int, mech: Any, private: int, tmpl: Any, count: int, data: Any, *more: Any
    ) -> int:
        length, handle = more
        rv = self._valid(mech, private, CKA_DECAPSULATE)
        if rv != CKR_OK:
            return rv
        ciphertext = bytes(data)[:length]
        if mech._obj.mechanism == CKM_ECDH1_DERIVE:
            peer = ec.EllipticCurvePublicKey.from_encoded_point(_CURVE, ciphertext)
            secret = self.key.exchange(ec.ECDH(), peer)
        else:
            if int(CKA_VALUE_LEN) in dict(decode_template(tmpl, count)):
                return int(CKR_TEMPLATE_INCONSISTENT)
            secret = self.key.decrypt(ciphertext, self._scheme(mech))
        return self._secret_key(tmpl, count, secret, handle)


def _both(token: _KemToken) -> None:
    kem = _KEMS[token.offered]
    _TESTS.test_host_opens_a_ciphertext_of_the_module(token, kem)
    _TESTS.test_module_opens_a_ciphertext_of_the_host(token, kem)


def _fails(test: Any, *args: Any) -> C.Classification:
    with pytest.raises(pytest.fail.Exception):
        test(*args)
    return C.get_records()[-1]


@_BY_NAME
def test_correct_module_passes(name: str) -> None:
    token = _KemToken(offered=name)
    _both(token)
    test_kem.test_encapsulate_into_a_buffer_that_is_too_small(token)
    assert C.get_records() == []
    assert token.objects == {}


@pytest.mark.parametrize(
    "form", [("der_point",), ("compressed_point",), ("compressed_point", "der_point")], ids="-".join
)
def test_each_form_of_the_point_is_taken(form: tuple[str, ...]) -> None:
    """Sections 6.3.16 and 6.3.17: a raw point or one in DER, compressed or not."""
    token = _KemToken(*form)
    _TESTS.test_host_opens_a_ciphertext_of_the_module(token, _KEMS["ECDH1_DERIVE"])
    assert C.get_records() == []
    record = _fails(
        _TESTS.test_host_opens_a_ciphertext_of_the_module,
        _KemToken(*form, "another_secret"),
        _KEMS["ECDH1_DERIVE"],
    )
    assert (record.reason, record.operation) == ("wrong_result", "C_EncapsulateKey")


@_BY_NAME
def test_another_secret_is_a_wrong_result(name: str) -> None:
    token, kem = _KemToken("another_secret", offered=name), _KEMS[name]
    for test, function in (
        (_TESTS.test_host_opens_a_ciphertext_of_the_module, "C_EncapsulateKey"),
        (_TESTS.test_module_opens_a_ciphertext_of_the_host, "C_DecapsulateKey"),
    ):
        record = _fails(test, token, kem)
        assert (record.reason, record.severity) == ("wrong_result", "CRITICAL")
        assert (record.operation, record.mechanism) == (function, f"CKM_{name}")
    assert token.objects == {}


def test_ciphertext_that_is_no_point_is_a_wrong_result() -> None:
    record = _fails(
        _TESTS.test_host_opens_a_ciphertext_of_the_module,
        _KemToken("no_ciphertext"),
        _KEMS["ECDH1_DERIVE"],
    )
    assert (record.reason, record.operation) == ("wrong_result", "C_EncapsulateKey")
    assert "another implementation cannot open the 65 bytes" in record.summary


@_BY_NAME
@pytest.mark.parametrize("code", [CKR_ENCRYPTED_DATA_INVALID, CKR_WRAPPED_KEY_INVALID])
def test_ciphertext_of_the_host_that_is_called_invalid(
    monkeypatch: pytest.MonkeyPatch, name: str, code: int
) -> None:
    def refuse(*_args: Any, **_kwargs: Any) -> int:
        raise refusal(code, "C_DecapsulateKey")

    monkeypatch.setattr(test_kem, "decapsulate_key", refuse)
    test = _TESTS.test_module_opens_a_ciphertext_of_the_host
    record = _fails(test, _KemToken(offered=name), _KEMS[name])
    assert (record.reason, record.operation) == ("wrong_result", "C_DecapsulateKey")


@_BY_NAME
def test_mechanism_without_the_flags_is_not_called(name: str) -> None:
    token = _KemToken(offered="SHA256")
    for test in (
        _TESTS.test_host_opens_a_ciphertext_of_the_module,
        _TESTS.test_module_opens_a_ciphertext_of_the_host,
    ):
        assert_skips(test, token, _KEMS[name], match=f"CKM_{name} is not offered with CKF_")
    assert_skips(
        test_kem.test_encapsulate_into_a_buffer_that_is_too_small, token, match="CKF_ENCAPSULATE"
    )
    assert token.asked == []


def test_module_that_hides_the_value_is_not_compared() -> None:
    assert_skips(_both, _KemToken("hides_values"), match="not compared: the token has none of")


@pytest.mark.parametrize(
    ("fault", "reason", "text"),
    [
        ("cuts_off", "accepted_invalid", "answered CKR_OK, so the caller sends a ciphertext"),
        ("writes_past", "self_contradiction", "wrote past it"),
        ("asks_for_too_little", "self_contradiction", "but asks for 64 bytes"),
        ("vendor_code", "self_contradiction", "a client needs CKR_BUFFER_TOO_SMALL to go on"),
    ],
)
def test_wrong_answer_to_a_short_buffer_fails(fault: str, reason: str, text: str) -> None:
    token = _KemToken(fault)
    record = _fails(test_kem.test_encapsulate_into_a_buffer_that_is_too_small, token)
    assert record.reason == reason
    assert text in record.summary
    assert token.asked == [0, 65, 64]
    assert token.objects == {}


def test_another_clean_code_for_a_short_buffer_is_an_expected_failure() -> None:
    with pytest.raises(pytest.xfail.Exception):
        test_kem.test_encapsulate_into_a_buffer_that_is_too_small(_KemToken("other_code"))
    assert [record.reason for record in C.get_records()] == ["nonspec_reject"]


class _NoSha1Token(_KemToken):
    """OAEP with SHA-256 only, as a policy without SHA-1 has it."""

    def _valid(self, mech: Any, key: int, usage: int) -> int:
        kind = ctypes.POINTER(CK_RSA_PKCS_OAEP_PARAMS)
        if ctypes.cast(mech._obj.pParameter, kind).contents.hashAlg == CKM_SHA_1:
            return int(CKR_OPERATION_NOT_VALIDATED)
        return super()._valid(mech, key, usage)

    @staticmethod
    def _scheme(mech: Any) -> Any:
        return padding.OAEP(padding.MGF1(hashes.SHA256()), hashes.SHA256(), None)


def test_oaep_has_another_hash_for_a_kem_of_a_token_without_sha_1() -> None:
    token = _NoSha1Token(offered="RSA_PKCS_OAEP")
    _both(token)
    assert not C.get_records()
