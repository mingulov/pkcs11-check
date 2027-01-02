"""The tests of rarely offered mechanisms: wrong results fail, unusual modules do not."""

from __future__ import annotations

import hashlib
from collections.abc import Callable, Iterator
from ctypes import memmove, string_at
from typing import Any

import pytest
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, utils

from pkcs11_check import classification as C  # noqa: N812 - existing classification convention
from pkcs11_check.raw import types_std as ck
from pkcs11_check.raw.rv import CkrAssertionError
from pkcs11_check.testcases import test_tls12 as tls
from pkcs11_check.testcases import test_uncommon_mechanisms as uncommon
from pkcs11_check.testcases.mechanism_catalog import MechEntry
from pkcs11_check.testcases.mechanism_registry import MECHANISM_REGISTRY
from pkcs11_check.testcases.test_mech_digest import TestMechDigest as MechDigest
from pkcs11_check.testcases.test_mech_multipart import TestMultipartDigest as MultipartDigest
from tests._scripted_objects import ObjectStore, parse, session

VALUE = int(ck.CKA_VALUE)
OK = int(ck.CKR_OK)
RFC_1319 = {b"abcdefghijklmnopqrstuvwxyz": bytes.fromhex("4e8ddff3650292ab5a4108c3aa47940b")}
ML_DSA_PUBLIC = bytes(range(256)) * 5 + bytes(32)


@pytest.fixture(autouse=True)
def _fresh() -> Iterator[None]:
    C.clear()
    yield
    C.clear()


class _Module(ObjectStore):
    """Correct, but for the one ``fault``."""

    def C_DeriveKey(  # noqa: N802
        self, session: int, mechanism: Any, base: int, template: Any, count: int, out: Any
    ) -> int:
        given, secret = mechanism._obj, self.objects[base][VALUE]
        if self.fault == "refuses":
            return int(ck.CKR_MECHANISM_INVALID)
        if given.mechanism == ck.CKM_MD2_KEY_DERIVATION:
            assert not given.pParameter
            made = RFC_1319[secret]
        else:
            params = ck.CK_SSL3_MASTER_KEY_DERIVE_PARAMS.from_address(given.pParameter)
            with_dh = given.mechanism == ck.CKM_TLS_MASTER_KEY_DERIVE_DH
            assert bool(params.pVersion) is not with_dh
            randoms = params.RandomInfo
            client = string_at(randoms.pClientRandom, randoms.ulClientRandomLen)
            server = string_at(randoms.pServerRandom, randoms.ulServerRandomLen)
            if self.fault == "wrong value":
                client, server = server, client
            made = tls._tls_prf_legacy_md5_sha1(secret, b"master secret", client, server, 48)
        if self.fault == "wrong value" and given.mechanism == ck.CKM_MD2_KEY_DERIVATION:
            made = hashlib.md5(secret, usedforsecurity=False).digest()
        wanted = parse(template, count)
        if self.fault == "sensitive":
            wanted[int(ck.CKA_SENSITIVE)] = b"\1"
        return self.add(wanted | {VALUE: made}, out, "C_DeriveKey")

    def C_GenerateKeyPair(  # noqa: N802
        self,
        session: int,
        mechanism: Any,
        public: Any,
        public_count: int,
        private: Any,
        private_count: int,
        public_out: Any,
        private_out: Any,
    ) -> int:
        if self.fault == "refuses":
            return int(ck.CKR_MECHANISM_INVALID)
        given = parse(public, public_count)
        if mechanism._obj.mechanism == ck.CKM_ML_DSA_KEY_PAIR_GEN:
            given[VALUE] = ML_DSA_PUBLIC
        else:
            self.key = ec.generate_private_key(ec.SECP256R1())
            shown = ec.generate_private_key(ec.SECP256R1()) if self.fault == "halves" else self.key
            point = shown.public_key().public_bytes(
                serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint
            )
            given[int(ck.CKA_EC_POINT)] = point if self.fault == "bare point" else b"\4\x41" + point
        self.add(given, public_out, "C_GenerateKeyPair")
        return self.add(parse(private, private_count), private_out, "C_GenerateKeyPair")

    def _give(self, made: bytes, out: Any, length: Any) -> int:
        if out:
            memmove(out, made, len(made))
        length._obj.value = len(made)
        return OK

    def C_SignInit(self, session: int, mechanism: Any, key: int) -> int:  # noqa: N802
        return OK

    def C_Sign(self, session: int, data: Any, size: int, out: Any, length: Any) -> int:  # noqa: N802
        prehashed = ec.ECDSA(utils.Prehashed(hashes.SHA256()))
        r, s = utils.decode_dss_signature(self.key.sign(string_at(data, size), prehashed))
        return self._give(r.to_bytes(32) + s.to_bytes(32), out, length)

    def C_VerifyInit(self, session: int, mechanism: Any, key: int) -> int:  # noqa: N802
        return int(ck.CKR_FUNCTION_NOT_SUPPORTED) if self.fault == "cannot verify" else OK

    def C_Verify(self, *_: Any) -> int:  # noqa: N802
        return int(ck.CKR_SIGNATURE_INVALID) if self.fault == "refuses its own" else OK

    def C_DigestInit(self, session: int, mechanism: Any) -> int:  # noqa: N802
        if self.fault == "refuses":
            return int(ck.CKR_MECHANISM_INVALID)
        params = ck.CK_MU_GEN_PARAMS.from_address(mechanism._obj.pParameter)
        assert bool(params.hKey) is not bool(params.ulTRLen)
        self.context, self.parts = string_at(params.pctx, params.ulctxLen), b""
        self.hash_of_key = (
            hashlib.shake_256(self.objects[params.hKey][VALUE]).digest(64)
            if params.hKey
            else string_at(params.pTR, params.ulTRLen)
        )
        return OK

    def C_Digest(self, session: int, data: Any, size: int, out: Any, length: Any) -> int:  # noqa: N802
        context = b"" if self.fault == "wrong value" else self.context
        formatted = bytes([0, len(context)]) + context + string_at(data, size)
        return self._give(hashlib.shake_256(self.hash_of_key + formatted).digest(64), out, length)

    def C_DigestUpdate(self, session: int, data: Any, size: int) -> int:  # noqa: N802
        if self.fault == "takes no parts":
            return int(ck.CKR_FUNCTION_NOT_SUPPORTED)
        before = b"" if self.fault == "last part only" else self.parts
        self.parts = before + string_at(data, size)
        return OK

    def C_DigestFinal(self, session: int, out: Any, length: Any) -> int:  # noqa: N802
        return self.C_Digest(session, self.parts, len(self.parts), out, length)


class _WithoutPublicValue(_Module):
    """Shows no CKA_VALUE of its public keys."""

    def readable(self, attributes: Any) -> bool:
        return attributes.get(VALUE) != ML_DSA_PUBLIC


def _mu_entry() -> MechEntry:
    mechanism = int(ck.CKM_ML_DSA_EXTERNAL_MU_GEN)
    config = MECHANISM_REGISTRY[mechanism]
    return MechEntry(mechanism, "ML_DSA_EXTERNAL_MU_GEN", int(ck.CKF_DIGEST), 0, 0, config)


def _the_digest_tests(name: str) -> Callable[[Any], None]:
    owner: Any = MultipartDigest() if "streaming" in name else MechDigest()
    return lambda rs: getattr(owner, name)(rs, _mu_entry())


#: The general tests of digests, with the parameter of the registry.
DIGEST_TESTS = (
    "test_streaming_equals_single",
    "test_streaming_single_chunk_equals_single",
    "test_known_empty",
    "test_length",
    "test_deterministic",
)

TESTS: dict[str, Callable[[Any], None]] = {
    "md2": uncommon.test_md2_key_derivation,
    "tls": tls.TestTLS10PreMasterKeyGen().test_tls_master_key_derive,
    "tls dh": tls.TestTLS10PreMasterKeyGen().test_tls_master_key_derive_dh,
    "extra bits": uncommon.test_ec_key_pair_with_extra_bits_signs,
    "mu, hash": uncommon.test_external_mu_from_the_hash_of_the_key,
    "mu, key": uncommon.test_external_mu_from_the_key,
    **{name: _the_digest_tests(name) for name in DIGEST_TESTS},
}


def _run(name: str, fault: str = "", kind: type[_Module] = _Module) -> None:
    module = kind(fault)
    try:
        TESTS[name](session(module))
    finally:
        assert not module.objects


@pytest.mark.parametrize("name", TESTS)
def test_a_correct_module_passes(name: str) -> None:
    _run(name)
    assert not C.get_records()


@pytest.mark.parametrize(
    ("name", "fault", "reason"),
    [
        ("md2", "wrong value", "wrong_result"),
        ("tls", "wrong value", "wrong_result"),
        ("tls dh", "wrong value", "wrong_result"),
        ("mu, hash", "wrong value", "wrong_result"),
        ("mu, key", "wrong value", "wrong_result"),
        ("mu, hash", "last part only", "wrong_result"),
        ("mu, key", "last part only", "wrong_result"),
        ("extra bits", "halves", "wrong_result"),
        ("extra bits", "refuses its own", "self_contradiction"),
    ],
)
def test_a_wrong_result_fails(name: str, fault: str, reason: str) -> None:
    with pytest.raises(pytest.fail.Exception):
        _run(name, fault)
    assert (C.get_records()[-1].reason, C.get_records()[-1].kind) == (reason, "crypto")


def test_a_digest_in_parts_differs() -> None:
    with pytest.raises(AssertionError, match="multipart digest .* != single-part"):
        _run("test_streaming_equals_single", "last part only")


@pytest.mark.parametrize("name", DIGEST_TESTS[:2])
def test_a_module_that_takes_no_parts_deviates(name: str) -> None:
    """The draft of 3.3 has it for "single-part and multiple-part digest operations"."""
    with pytest.raises(pytest.xfail.Exception):
        _run(name, "takes no parts")


@pytest.mark.parametrize("fault", ["bare point", "cannot verify"])
def test_an_unusual_module_with_a_good_key_pair_passes(fault: str) -> None:
    """The point without its DER wrapping, or C_Verify absent: the signature still proves it."""
    _run("extra bits", fault)


def test_a_derived_value_that_stays_hidden_is_no_failure() -> None:
    _run("md2", "sensitive")
    assert [record.reason for record in C.get_records()] == ["not_operational"]


def test_a_public_key_without_a_readable_value_is_no_failure() -> None:
    _run("mu, key", kind=_WithoutPublicValue)
    assert "wrong_result" not in [record.reason for record in C.get_records()]


@pytest.mark.parametrize("name", TESTS)
def test_a_refusal_is_no_wrong_result(name: str) -> None:
    with pytest.raises((CkrAssertionError, pytest.xfail.Exception)):
        _run(name, "refuses")
    assert "wrong_result" not in [record.reason for record in C.get_records()]
