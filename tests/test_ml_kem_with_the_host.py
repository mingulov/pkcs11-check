"""ML-KEM and HashML-DSA of a module are compared with another implementation.

A module that makes the same mistake in both of its functions passes every round trip with
itself. These modules in software do that, and take no private key.
"""

from __future__ import annotations

import ctypes
import hashlib
import sys
from collections.abc import Iterator
from typing import Any

import pytest
from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
from cryptography.hazmat.primitives.asymmetric import mldsa, mlkem

from pkcs11_check import classification as C  # noqa: N812 - existing classification convention
from pkcs11_check.raw import types_std as ck
from pkcs11_check.raw.recipes import AttrReadResult
from pkcs11_check.raw.rv import CkrAssertionError
from pkcs11_check.testcases import _local_verify, _parameter_sets, test_hash_ml_dsa, test_kem
from tests.test_genuine_data import refusal, verdict
from tests.test_vendor_code_sites import gives, replace

NO_SKIP_OR_XFAIL = True

_HOST_OPENS = (
    test_kem.TestMLKEMWithAnotherImplementation().test_host_opens_a_ciphertext_of_the_module
)
_MODULE_OPENS = (
    test_kem.TestMLKEMWithAnotherImplementation().test_module_opens_a_ciphertext_of_the_host
)
_SETS = ["ML_KEM_768", "ML_KEM_1024"]
_PUBLIC = {
    int(ck.CKP_ML_KEM_768): mlkem.MLKEM768PublicKey,
    int(ck.CKP_ML_KEM_1024): mlkem.MLKEM1024PublicKey,
}


@pytest.fixture(autouse=True)
def _fresh() -> Iterator[None]:
    C.clear()
    yield
    C.clear()


def _flipped(data: bytes) -> bytes:
    return bytes([data[0] ^ 1]) + data[1:]


class _KemToken:
    """ML-KEM in software. ``faults`` say what is wrong with it; it counts its calls."""

    raw = object()
    sh = 1

    def __init__(self, *faults: str) -> None:
        self.faults = faults
        self.key = mlkem.MLKEM768PrivateKey.generate()
        self.values: dict[int, Any] = {1: self.key.public_key().public_bytes_raw()}
        self.calls: list[str] = []
        self.last: tuple[bytes, bytes] | None = None

    def has_mechanism(self, name: str) -> bool:
        return "no ML-KEM" not in self.faults and name.startswith("ML_KEM")

    def _keep(self, value: Any) -> int:
        self.values[len(self.values) + 10] = value
        return len(self.values) + 9

    def generate(self, *_args: Any, **_kwargs: Any) -> tuple[int, int]:
        self.calls.append("generate")
        return 1, 2

    def read(self, _raw: Any, _sh: int, handle: int, _wanted: Any, **_kw: Any) -> AttrReadResult:
        self.calls.append("read")
        result = AttrReadResult()
        if "short public key" in self.faults and handle == 1:
            result[ck.CKA_VALUE] = self.values[1][:-1]
        elif "keeps secrets" not in self.faults or handle == 1:
            result[ck.CKA_VALUE] = self.values[handle]
        return result

    def load(self, *_args: Any, value: bytes, parameter_set: int, **_kwargs: Any) -> int:
        self.calls.append("import")
        if "only 768" in self.faults and parameter_set != ck.CKP_ML_KEM_768:
            raise refusal(int(ck.CKR_PARAMETER_SET_NOT_SUPPORTED), "C_CreateObject")
        return self._keep(_PUBLIC[parameter_set].from_public_bytes(value))

    def encapsulate(
        self, _raw: Any, _sh: int, key: int, _mechanism: Any, **_kwargs: Any
    ) -> tuple[int, bytes]:
        self.calls.append("encapsulate")
        secret, ciphertext = self.values[key].encapsulate()
        if "changes ciphertexts" in self.faults:
            ciphertext = _flipped(ciphertext)
        return self._keep(secret), ciphertext

    def decapsulate(
        self, _raw: Any, _sh: int, _key: int, _mechanism: Any, ciphertext: bytes, **_kwargs: Any
    ) -> int:
        self.calls.append("decapsulate")
        if "changes ciphertexts" in self.faults:
            ciphertext = _flipped(ciphertext)
        secret = self.key.decapsulate(ciphertext)
        if "does not check" in self.faults:
            if (
                self.last
                and len(set(zip(self.last[0], ciphertext, strict=True)))
                and (sum(a != b for a, b in zip(self.last[0], ciphertext, strict=True)) == 1)
            ):
                secret = self.last[1]
            self.last = (ciphertext, secret)
        elif "says no" in self.faults and self.last and self.last[0] != ciphertext:
            raise refusal(int(ck.CKR_WRAPPED_KEY_INVALID), "C_DecapsulateKey")
        else:
            self.last = (ciphertext, secret)
        return self._keep(secret)


def _kem(monkeypatch: pytest.MonkeyPatch, *faults: str) -> _KemToken:
    token = _KemToken(*faults)
    replace(
        monkeypatch,
        test_kem,
        gen_keypair=token.generate,
        read_attributes=token.read,
        import_pqc_public_key=token.load,
        encapsulate_key=token.encapsulate,
        decapsulate_key=token.decapsulate,
        destroy_quietly=gives(None),
        has_function=gives(True),
    )
    return token


def test_a_right_module_passes_with_few_calls(monkeypatch: pytest.MonkeyPatch) -> None:
    token = _kem(monkeypatch)
    _MODULE_OPENS(token)
    assert token.calls == ["generate", "read", "decapsulate", "read", "decapsulate", "read"]
    token.calls.clear()
    for param_set in _SETS:
        _HOST_OPENS(token, param_set)
    assert token.calls == ["import", "encapsulate", "read"] * 2
    assert C.get_records() == []


def test_a_module_that_agrees_only_with_itself(monkeypatch: pytest.MonkeyPatch) -> None:
    token = _kem(monkeypatch, "changes ciphertexts")
    assert verdict(lambda: _MODULE_OPENS(token)) == ("fail", "wrong_result")
    for param_set in _SETS:
        assert verdict(lambda param_set=param_set: _HOST_OPENS(token, param_set)) == (
            "fail",
            "wrong_result",
        )


def test_a_module_that_does_not_check_the_ciphertext(monkeypatch: pytest.MonkeyPatch) -> None:
    token = _kem(monkeypatch, "does not check")
    assert verdict(lambda: _MODULE_OPENS(token)) == ("fail", "accepted_invalid")


def test_a_module_may_refuse_a_changed_ciphertext(monkeypatch: pytest.MonkeyPatch) -> None:
    _MODULE_OPENS(_kem(monkeypatch, "says no"))
    assert C.get_records() == []


def test_a_public_key_that_is_none(monkeypatch: pytest.MonkeyPatch) -> None:
    token = _kem(monkeypatch, "short public key")
    assert verdict(lambda: _MODULE_OPENS(token)) == ("fail", "wrong_result")
    assert token.calls == ["generate", "read"]


def test_secrets_that_cannot_be_read_are_recorded(monkeypatch: pytest.MonkeyPatch) -> None:
    token = _kem(monkeypatch, "keeps secrets")
    assert verdict(lambda: _MODULE_OPENS(token)) == ("xfail", "not_operational")
    assert verdict(lambda: _HOST_OPENS(token, "ML_KEM_768")) == ("xfail", "not_operational")


def test_a_module_without_a_parameter_set(monkeypatch: pytest.MonkeyPatch) -> None:
    token = _kem(monkeypatch, "only 768")
    _HOST_OPENS(token, "ML_KEM_768")
    with pytest.raises(CkrAssertionError) as caught:
        _HOST_OPENS(token, "ML_KEM_1024")
    # The run skips the test for it, see `_unjudged_refusal.judge`.
    assert _parameter_sets.skip_reason(caught.value) is not None


@pytest.mark.parametrize("name", ["ML_KEM_512", *_SETS])
@pytest.mark.parametrize("right", [True, False])
def test_the_ciphertext_size_is_that_of_the_requested_set(
    monkeypatch: pytest.MonkeyPatch, name: str, right: bool
) -> None:
    sizes = {
        int(ck.CKP_ML_KEM_512): 768,
        int(ck.CKP_ML_KEM_768): 1088,
        int(ck.CKP_ML_KEM_1024): 1568,
    }

    def generate(*_args: Any, pub_base: list[Any], **_kwargs: Any) -> tuple[int, int]:
        (asked,) = (packed.attribute for packed in pub_base)
        assert asked.type == ck.CKA_PARAMETER_SET
        return int.from_bytes(ctypes.string_at(asked.pValue, asked.ulValueLen), sys.byteorder), 2

    def encapsulate(_raw: Any, _sh: int, key: int, *_a: Any, **_k: Any) -> tuple[int, bytes]:
        other = {768: 1088, 1088: 1568, 1568: 768}
        return 3, bytes(sizes[key] if right else other[sizes[key]])

    token = _kem(monkeypatch)
    replace(monkeypatch, test_kem, gen_keypair=generate, encapsulate_key=encapsulate)
    test = test_kem.TestMLKEMCiphertextSize().test_ciphertext_size
    size = sizes[int(getattr(ck, f"CKP_{name}"))]
    wanted = ("pass", None) if right else ("fail", "wrong_result")
    assert verdict(lambda: test(token, name, size)) == wanted


def test_a_host_without_ml_kem_is_named(monkeypatch: pytest.MonkeyPatch) -> None:
    token = _kem(monkeypatch)

    class Without:
        @staticmethod
        def generate() -> Any:
            raise UnsupportedAlgorithm("no")

        @staticmethod
        def from_public_bytes(_data: bytes) -> Any:
            raise UnsupportedAlgorithm("no")

    monkeypatch.setattr(test_kem, "_HOST_PRIVATE_KEYS", {"ML_KEM_768": Without})
    monkeypatch.setattr(test_kem.mlkem, "MLKEM768PublicKey", Without)
    with pytest.raises(pytest.skip.Exception, match="cryptography has no ML-KEM"):
        _HOST_OPENS(token, "ML_KEM_768")
    assert token.calls == []
    with pytest.raises(pytest.skip.Exception, match="cryptography has no ML-KEM"):
        _MODULE_OPENS(token)


# --- HashML-DSA -----------------------------------------------------------------------------


class _HashToken:
    """HashML-DSA in software, with the mechanisms for one hash function each."""

    raw = object()
    sh = 1

    def __init__(self, *faults: str) -> None:
        self.faults = faults
        self.key = mldsa.MLDSA65PrivateKey.generate()
        self.public = self.key.public_key().public_bytes_raw()

    def has_mechanism(self, _name: str) -> bool:
        return True

    def _mu(self, mechanism: int, data: bytes, mech_param: Any) -> bytes:
        names = {int(value): name for name, value in test_hash_ml_dsa._HASH_VARIANTS.items()}
        if int(mechanism) in names:
            mu = _local_verify.hash_ml_dsa_mu(
                self.public, names[int(mechanism)].removeprefix("HASH_ML_DSA_"), data
            )
        else:
            by_digest = {
                getattr(hashlib, name.lower())(test_hash_ml_dsa._MESSAGE).digest(): name
                for name in ("SHA256", "SHA384", "SHA512", "SHA3_256")
            }
            mu = _local_verify.hash_ml_dsa_mu(
                self.public, by_digest[data], test_hash_ml_dsa._MESSAGE
            )
        return _flipped(mu) if "signs other data" in self.faults else mu

    def sign(
        self, _raw: Any, _sh: int, _key: int, mechanism: Any, data: bytes, *, mech_param: Any = None
    ) -> bytes:
        return bytes(self.key.sign_mu(self._mu(mechanism, data, mech_param)))

    def verify(
        self,
        _raw: Any,
        _sh: int,
        _key: int,
        mechanism: Any,
        data: bytes,
        sig: bytes,
        *,
        mech_param: Any = None,
    ) -> bool:
        if "verify refuses" in self.faults:
            return False
        try:
            self.key.public_key().verify_mu(sig, self._mu(mechanism, data, mech_param))
        except InvalidSignature:
            return False
        return True


def _hash_ml_dsa(monkeypatch: pytest.MonkeyPatch, *faults: str) -> list[Any]:
    token = _HashToken(*faults)
    value = AttrReadResult()
    value[ck.CKA_VALUE] = token.public
    replace(
        monkeypatch,
        test_hash_ml_dsa,
        _generate_ml_dsa_keypair=gives((1, 2)),
        sign_single=token.sign,
        verify_single=token.verify,
        destroy_quietly=gives(None),
    )
    monkeypatch.setattr(_local_verify, "read_attributes", gives(value))
    generic, single = (
        test_hash_ml_dsa.TestHashMLDSAGeneric(),
        test_hash_ml_dsa.TestHashMLDSAVariants(),
    )
    calls: list[Any] = [
        lambda: generic.test_sign_verify_roundtrip(token, "SHA3-256", int(ck.CKM_SHA3_256)),
        lambda: generic.test_sign_verify_roundtrip(token, "SHA-512", int(ck.CKM_SHA512)),
    ]
    for name in test_hash_ml_dsa._VARIANT_NAMES:
        calls.append(lambda name=name: single.test_sign_verify_roundtrip(token, name))
        calls.append(lambda name=name: single.test_empty_message(token, name))
    return calls


@pytest.mark.parametrize(
    ("fault", "wanted"),
    [
        ("", ("pass", None)),
        ("signs other data", ("fail", "wrong_result")),
        ("verify refuses", ("fail", "self_contradiction")),
    ],
)
def test_a_signature_over_a_hash_is_verified_by_the_host(
    monkeypatch: pytest.MonkeyPatch, fault: str, wanted: tuple[str, str | None]
) -> None:
    for call in _hash_ml_dsa(monkeypatch, fault):
        assert verdict(call) == wanted


def test_the_hash_variants_format_the_message_as_fips_204_says() -> None:
    """The values are from another script, which verifies the official signatures with them."""
    public_key = bytes(range(256)) * 7 + bytes(160)
    expected = {
        "SHA224": "125a1e004ab49637cdb5226a9bab8b16",
        "SHA256": "6e9d5e0c82f815b597bd2680db9b3c1f",
        "SHA384": "e1364bf6ae94e66917df1a8ccce63e01",
        "SHA512": "3544d738bc8762c1f4a6ead69cab5f95",
        "SHA3_224": "ba68725f92a5c5328a95b2968439114c",
        "SHA3_256": "493d26064f841cf94ff56eb4b7ebec81",
        "SHA3_384": "accb36f60e6f09a08868b9f75c9da1c0",
        "SHA3_512": "cf3781610155faca7d9b98e107ea5944",
        "SHAKE128": "10a32f96986ff59f14b6d03e0c3e2e88",
        "SHAKE256": "b8047079f281cc9c63fe7a4caa882810",
    }
    assert {
        name: _local_verify.hash_ml_dsa_mu(public_key, name, b"abc").hex()[:32] for name in expected
    } == expected
    assert {name.removeprefix("HASH_ML_DSA_") for name in test_hash_ml_dsa._HASH_VARIANTS} == set(
        expected
    )


def _other_set_token(monkeypatch: pytest.MonkeyPatch, parameter_set: int) -> _KemToken:
    """A token that makes ML-KEM keys of ``parameter_set`` only."""
    token = _kem(monkeypatch)
    private = {
        int(ck.CKP_ML_KEM_768): mlkem.MLKEM768PrivateKey,
        int(ck.CKP_ML_KEM_1024): mlkem.MLKEM1024PrivateKey,
    }.get(parameter_set)

    def generate(*_args: Any, pub_base: list[Any], **_kwargs: Any) -> tuple[int, int]:
        asked = ctypes.c_ulong.from_address(pub_base[0].attribute.pValue).value
        token.calls.append("generate")
        if asked != parameter_set:
            raise refusal(int(ck.CKR_PARAMETER_SET_NOT_SUPPORTED), "C_GenerateKeyPair")
        if private is not None:
            token.key = private.generate()
            token.values[1] = token.key.public_key().public_bytes_raw()
        return 1, 2

    monkeypatch.setattr(test_kem, "gen_keypair", generate)
    return token


def test_the_host_seals_for_the_set_that_the_token_has(monkeypatch: pytest.MonkeyPatch) -> None:
    token = _other_set_token(monkeypatch, int(ck.CKP_ML_KEM_1024))
    _MODULE_OPENS(token)
    assert token.calls == ["generate", "generate", "read", *["decapsulate", "read"] * 2]


def test_without_a_set_of_the_host_there_is_nothing_to_compare(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    token = _other_set_token(monkeypatch, int(ck.CKP_ML_KEM_512))
    with pytest.raises(pytest.skip.Exception, match="ML-KEM-512"):
        _MODULE_OPENS(token)
