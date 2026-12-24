"""An ML-DSA signature is judged by the host, and not only by the module that made it.

A module that signs something else, and accepts that in C_Verify, passed. A module with a
right signature that its own C_Verify refuses was sometimes called "not operational". Now
each test says which of the two functions is wrong.
"""

from __future__ import annotations

import ctypes
import hashlib
from collections.abc import Callable
from typing import Any

import pytest
from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
from cryptography.hazmat.primitives.asymmetric import mldsa

from pkcs11_check import classification, compliance
from pkcs11_check.raw import types_std as ck
from pkcs11_check.raw.recipes import AttrReadResult
from pkcs11_check.raw.rv import CkrAssertionError
from pkcs11_check.testcases import (
    _local_verify,
    test_cctv_mldsa,
    test_extended_mechanisms,
    test_pqc_sign,
)
from pkcs11_check.testcases.acvp import test_acvp_mldsa
from pkcs11_check.testcases.wycheproof import test_wycheproof_mldsa_context
from tests._skip_assert import assert_runs

_PRIVATE_KEYS: dict[int, Any] = {
    int(ck.CKP_ML_DSA_44): mldsa.MLDSA44PrivateKey,
    int(ck.CKP_ML_DSA_65): mldsa.MLDSA65PrivateKey,
    int(ck.CKP_ML_DSA_87): mldsa.MLDSA87PrivateKey,
}
_PUBLIC, _PRIVATE = 11, 12


@pytest.fixture(autouse=True)
def _clean() -> Any:
    classification.clear()
    compliance.clear_notes()
    yield
    classification.clear()
    compliance.clear_notes()


class _Token:
    """One key pair in software. ``faults`` say what is wrong with the module."""

    raw = object()
    sh = 1

    def __init__(self, parameter_set: int, *faults: str) -> None:
        self.key = _PRIVATE_KEYS[int(parameter_set)].generate()
        self.public = self.key.public_key().public_bytes_raw()
        self.faults = faults
        self.asked: list[int] = []

    def has_mechanism(self, _name: str) -> bool:
        return True

    def has_mechanism_flag(self, _mechanism: Any, _flag: int) -> bool:
        return True

    def _answer(self, data: bytes, mech_param: Any) -> tuple[bytes, bytes]:
        """The bytes and the context that this module really signs."""
        context = _context_of(mech_param)
        if "ignores the context" in self.faults:
            context = b""
        if "signs other data" in self.faults:
            data = data[:-1] + bytes([data[-1] ^ 1])
        return data, context

    def sign(
        self, _raw: Any, _sh: int, key: int, mechanism: int, data: bytes, *, mech_param: Any = None
    ) -> bytes:
        assert key == _PRIVATE
        self.asked.append(int(mechanism))
        data, context = self._answer(data, mech_param)
        if "one byte" in self.faults:
            return b"\1"
        if mechanism == ck.CKM_ML_DSA_EXTERNAL_MU:
            return bytes(self.key.sign_mu(data))
        return bytes(self.key.sign(data, context or None))

    def verify(
        self,
        _raw: Any,
        _sh: int,
        key: int,
        mechanism: int,
        data: bytes,
        signature: bytes,
        *,
        mech_param: Any = None,
    ) -> bool:
        assert key == _PUBLIC
        if "verify refuses" in self.faults:
            return False
        if "one byte" in self.faults:
            return signature == b"\1"
        data, context = self._answer(data, mech_param)
        try:
            if mechanism == ck.CKM_ML_DSA_EXTERNAL_MU:
                self.key.public_key().verify_mu(signature, data)
            else:
                self.key.public_key().verify(signature, data, context or None)
        except InvalidSignature:
            return False
        return True

    def read(self, _raw: Any, _sh: int, handle: int, wanted: list[int]) -> AttrReadResult:
        assert (handle, wanted) == (_PUBLIC, [ck.CKA_VALUE])
        result = AttrReadResult()
        if "key read is refused" in self.faults:
            raise CkrAssertionError("refused", int(ck.CKR_ATTRIBUTE_TYPE_INVALID))
        if "key read breaks" in self.faults:
            raise CkrAssertionError("broken", int(ck.CKR_DEVICE_ERROR))
        if "key not given" not in self.faults:
            result[ck.CKA_VALUE] = self.public
        if "key in a wrapper" in self.faults:
            result[ck.CKA_VALUE] = b"\x30\x82" + self.public
        if "key not delivered" in self.faults:
            result.unproved_delivery.add(int(ck.CKA_VALUE))
        return result


def _context_of(mech_param: Any) -> bytes:
    if mech_param is None:
        return b""
    return ctypes.string_at(mech_param.params.pContext, mech_param.params.ulContextLen)


def _install(token: _Token, monkeypatch: pytest.MonkeyPatch, module: Any) -> None:
    answers = {
        "sign_single": token.sign,
        "verify_single": token.verify,
        "destroy_quietly": lambda *_a: None,
        "import_pqc_private_key": lambda *_a, **_k: _PRIVATE,
        "import_pqc_public_key": lambda *_a, **_k: _PUBLIC,
        "gen_keypair": lambda *_a, **_k: (_PUBLIC, _PRIVATE),
        "_gen_mldsa_keypair": lambda *_a, **_k: (_PUBLIC, _PRIVATE),
    }
    for name, answer in answers.items():
        if hasattr(module, name):
            monkeypatch.setattr(module, name, answer)
    monkeypatch.setattr(_local_verify, "read_attributes", token.read)


def _run_context(token: _Token, monkeypatch: pytest.MonkeyPatch) -> None:
    _install(token, monkeypatch, test_wycheproof_mldsa_context)
    message, context = b"a message", b"a context"
    vec = {
        "_private_key": "01",
        "_public_key": token.public.hex(),
        "_param_set": ck.CKP_ML_DSA_44,
        "msg": message.hex(),
        "ctx": context.hex(),
        "sig": token.key.sign(message, context).hex(),
        "flags": [],
    }
    test_wycheproof_mldsa_context.test_mldsa_context("made:tc1", vec, token)


def _acvp_row(token: _Token, **fields: Any) -> dict[str, Any]:
    return {
        "param_set": "ML-DSA-44",
        "parameter_set": ck.CKP_ML_DSA_44,
        "sk": b"private",
        "pk": token.public,
        "msg": b"a message",
        "context": b"",
        "pre_hash": "pure",
        "hash_alg": "none",
        **fields,
    }


def _run_siggen(token: _Token, monkeypatch: pytest.MonkeyPatch, **fields: Any) -> None:
    _install(token, monkeypatch, test_acvp_mldsa)
    row = _acvp_row(token, **fields)
    test_acvp_mldsa.TestMlDsaSigGen().test_mldsa_siggen(token, "made:tc1", row)


def _run_siggen_with_context(token: _Token, monkeypatch: pytest.MonkeyPatch) -> None:
    _run_siggen(token, monkeypatch, context=b"a context")


def _run_keygen(token: _Token, monkeypatch: pytest.MonkeyPatch) -> None:
    _install(token, monkeypatch, test_acvp_mldsa)
    monkeypatch.setattr(test_acvp_mldsa, "skip_duplicate_pkcs11_input", lambda *_a: None)
    test_acvp_mldsa.TestMlDsaKeyGen().test_mldsa_keygen(token, "made:tc1", _acvp_row(token))


def _run_cctv(token: _Token, monkeypatch: pytest.MonkeyPatch) -> None:
    _install(token, monkeypatch, test_cctv_mldsa)
    monkeypatch.setattr(test_cctv_mldsa, "_BENCHMARK_DIR", _Exists())
    vec = {"param_name": "ML-DSA-44", "param_set": ck.CKP_ML_DSA_44, "msg": b"a message"}
    test_cctv_mldsa.test_cctv_mldsa_sign_verify(token, "made-msg1", vec)


class _Exists:
    def exists(self) -> bool:
        return True


def _run_external_mu(token: _Token, monkeypatch: pytest.MonkeyPatch) -> None:
    _install(token, monkeypatch, test_extended_mechanisms)
    test_extended_mechanisms.TestMLDSAExternalMU().test_external_mu_sign_verify_with_dummy_mu(token)


def _run_pqc_sign(token: _Token, monkeypatch: pytest.MonkeyPatch) -> None:
    _install(token, monkeypatch, test_pqc_sign)
    test_pqc_sign.TestMLDSASignVerify().test_sign_and_verify(token)


type _Run = Callable[[_Token, pytest.MonkeyPatch], None]
#: Each test, its parameter set, and whether the key is one that the token generated.
_TESTS: dict[str, tuple[_Run, int, bool]] = {
    "context": (_run_context, ck.CKP_ML_DSA_44, False),
    "siggen": (_run_siggen, ck.CKP_ML_DSA_44, False),
    "siggen with context": (_run_siggen_with_context, ck.CKP_ML_DSA_44, False),
    "keygen": (_run_keygen, ck.CKP_ML_DSA_44, True),
    "cctv": (_run_cctv, ck.CKP_ML_DSA_44, True),
    "external mu": (_run_external_mu, ck.CKP_ML_DSA_65, True),
    "pqc sign": (_run_pqc_sign, ck.CKP_ML_DSA_65, True),
}
_ALL = pytest.mark.parametrize("name", list(_TESTS))
_GENERATED = pytest.mark.parametrize("name", [n for n, (_r, _p, own) in _TESTS.items() if own])


@_ALL
def test_a_right_module_passes(name: str, monkeypatch: pytest.MonkeyPatch) -> None:
    run, parameter_set, _own = _TESTS[name]
    assert_runs(run, _Token(parameter_set), monkeypatch)
    assert not classification.get_records()
    assert not compliance.get_notes()


@_ALL
@pytest.mark.parametrize("fault", ["signs other data", "one byte"])
def test_a_wrong_signature_that_the_module_accepts_is_a_wrong_result(
    name: str, fault: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    run, parameter_set, _own = _TESTS[name]
    with pytest.raises(pytest.fail.Exception, match="C_Sign"):
        run(_Token(parameter_set, fault), monkeypatch)
    (record,) = classification.get_records()
    assert (record.reason, record.kind, record.operation) == ("wrong_result", "crypto", "C_Sign")


@pytest.mark.parametrize("name", ["context", "siggen with context"])
def test_a_context_that_is_ignored_is_a_wrong_signature(
    name: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    run, parameter_set, _own = _TESTS[name]
    with pytest.raises(pytest.fail.Exception, match="under the given context"):
        run(_Token(parameter_set, "ignores the context"), monkeypatch)
    (record,) = classification.get_records()
    assert (record.reason, record.operation) == ("wrong_result", "C_Sign")


@_ALL
def test_a_right_signature_that_the_module_refuses_is_an_error_of_verify(
    name: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    run, parameter_set, _own = _TESTS[name]
    with pytest.raises(pytest.fail.Exception, match="so C_Verify is wrong"):
        run(_Token(parameter_set, "verify refuses"), monkeypatch)
    (record,) = classification.get_records()
    assert (record.reason, record.operation) == ("self_contradiction", "C_Verify")


@_ALL
def test_without_a_host_check_the_own_verify_still_counts(
    name: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    class _NoKey:
        @staticmethod
        def from_public_bytes(_data: bytes) -> Any:
            raise UnsupportedAlgorithm("no ML-DSA here")

    keys = dict.fromkeys(_local_verify._ML_DSA_PUBLIC_KEYS, _NoKey)
    monkeypatch.setattr(_local_verify, "_ML_DSA_PUBLIC_KEYS", keys)
    run, parameter_set, _own = _TESTS[name]
    assert_runs(run, _Token(parameter_set), monkeypatch)
    (note,) = compliance.get_notes()
    assert "this host has no ML-DSA" in note.description
    with pytest.raises(pytest.fail.Exception, match="nothing here can tell which"):
        run(_Token(parameter_set, "verify refuses"), monkeypatch)


@_GENERATED
@pytest.mark.parametrize("fault", ["key read is refused", "key not given", "key not delivered"])
def test_a_key_that_cannot_be_read_costs_only_the_host_check(
    name: str, fault: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    run, parameter_set, _own = _TESTS[name]
    assert_runs(run, _Token(parameter_set, fault), monkeypatch)
    (note,) = compliance.get_notes()
    assert "no public key can be read from CKA_VALUE" in note.description
    with pytest.raises(pytest.fail.Exception):
        run(_Token(parameter_set, fault, "verify refuses"), monkeypatch)
    with pytest.raises(pytest.fail.Exception, match="1 bytes"):
        run(_Token(parameter_set, fault, "one byte"), monkeypatch)


@_GENERATED
def test_an_error_of_the_module_in_that_read_is_not_hidden(
    name: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    run, parameter_set, _own = _TESTS[name]
    with pytest.raises(AssertionError, match="broken"):
        run(_Token(parameter_set, "key read breaks"), monkeypatch)


@_GENERATED
def test_a_key_of_a_wrong_length_does_not_blame_the_signature(
    name: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Only the test of the generated key itself is about the length of the key."""
    run, parameter_set, _own = _TESTS[name]
    token = _Token(parameter_set, "key in a wrapper")
    if name == "keygen":
        with pytest.raises(pytest.xfail.Exception, match="1314 bytes, and not 1312"):
            run(token, monkeypatch)
        (record,) = classification.get_records()
        assert (record.reason, record.kind) == ("not_operational", "metadata")
        assert record.operation == "C_GetAttributeValue"
    else:
        assert_runs(run, token, monkeypatch)
    (note,) = compliance.get_notes()
    assert "only the length of the signature" in note.description


def test_the_message_representative_of_a_pre_hash_signature() -> None:
    """The host computes mu, so that it can verify the pre-hash signatures of the data."""
    rows = [row for _id, row in test_acvp_mldsa._SIGGEN_VECTORS if row["pre_hash"] == "preHash"]
    assert len(rows) == 78
    assert len({row["hash_alg"] for row in rows}) == 10
    for row in rows:
        mu = test_acvp_mldsa.mldsa_prehash_mu(
            row["pk"], row["msg"], row["hash_alg"], row["context"]
        )
        args = (row["parameter_set"], row["pk"], mu, row["expected_sig"])
        assert _local_verify.ml_dsa_local(*args, is_mu=True) in (True, None)


@pytest.mark.parametrize("right", [True, False])
def test_a_pre_hash_signature_is_verified(right: bool, monkeypatch: pytest.MonkeyPatch) -> None:
    token = _Token(ck.CKP_ML_DSA_44)
    message, context = b"a message", b"a context"
    fields = {"pre_hash": "preHash", "hash_alg": "SHA2-256", "msg": message, "context": context}

    def sign(*_args: Any, **_kwargs: Any) -> bytes:
        oid = bytes.fromhex("0609608648016503040201" if right else "0609608648016503040202")
        digest = hashlib.sha256(message).digest()
        framed = b"\1" + bytes([len(context)]) + context + oid + digest
        tr = hashlib.shake_256(token.public).digest(64)
        return bytes(token.key.sign_mu(hashlib.shake_256(tr + framed).digest(64)))

    monkeypatch.setattr(token, "sign", sign)
    monkeypatch.setattr(token, "verify", lambda *_a, **_k: True)
    if right:
        assert_runs(_run_siggen, token, monkeypatch, **fields)
        assert not classification.get_records()
        return
    with pytest.raises(pytest.fail.Exception, match="C_Sign"):
        _run_siggen(token, monkeypatch, **fields)
