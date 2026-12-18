"""Offline checks for the held SHA-256/MGF1-SHA256 RSA-PSS preview cases."""

from __future__ import annotations

import hashlib
from types import SimpleNamespace
from typing import Literal

import pytest
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding, rsa, utils

from pkcs11_check.raw.pack import PackedMechanism
from pkcs11_check.raw.types_std import (
    CKG_MGF1_SHA256,
    CKM_RSA_PKCS_PSS,
    CKM_SHA256,
    CKM_SHA256_RSA_PKCS_PSS,
)
from pkcs11_check.testcases.characterization_disposable import probe_verify
from pkcs11_check.testcases.characterization_disposable._crypto import CryptoObservation


@pytest.mark.parametrize("size", (0, 5, 245))
@pytest.mark.parametrize("form", ("provider_message", "host_digest"))
def test_public_pss_sha256_vectors_wire_exact_bytes(
    monkeypatch: pytest.MonkeyPatch,
    size: int,
    form: Literal["provider_message", "host_digest"],
) -> None:
    vector_id = f"rsa2048-sha256-mgf-sha256-salt32-msg{size}"
    assert vector_id in probe_verify._PSS_IDS
    row = probe_verify.public_vector(vector_id)
    message = bytes.fromhex(row["message_hex"])
    signature = bytes.fromhex(row["signature_hex"])
    assert len(message) == size and len(signature) == 256

    public = rsa.RSAPublicNumbers(int(row["e_hex"], 16), int(row["n_hex"], 16)).public_key()
    assert public.key_size == 2048
    pss = padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=32)
    public.verify(signature, message, pss, hashes.SHA256())
    with pytest.raises(InvalidSignature):
        public.verify(signature, message + b"\x00", pss, hashes.SHA256())

    expected = hashlib.sha256(message).digest() if form == "host_digest" else message
    mechanism = CKM_RSA_PKCS_PSS if form == "host_digest" else CKM_SHA256_RSA_PKCS_PSS
    calls = []

    def check(
        _objects: object,
        obs: CryptoObservation,
        _import: object,
        packed: PackedMechanism,
        data: bytes,
        supplied_signature: bytes,
    ) -> None:
        assert data == expected and supplied_signature == signature
        assert int(packed.ck.mechanism) == int(mechanism)
        assert int(packed.params.hashAlg) == int(CKM_SHA256)
        assert int(packed.params.mgf) == int(CKG_MGF1_SHA256)
        assert int(packed.params.sLen) == 32
        assert obs.parameters["message_length"] == len(expected)
        assert obs.parameters["input_form"] == form
        assert obs.oracle_id == f"fixed-positive-{vector_id}"
        algorithm = utils.Prehashed(hashes.SHA256()) if form == "host_digest" else hashes.SHA256()
        public.verify(supplied_signature, data, pss, algorithm)
        calls.append(True)

    monkeypatch.setattr(probe_verify, "verify_positive", check)
    probe_verify.test_rsa_pss_verify_public_signature(
        SimpleNamespace(session=SimpleNamespace()), lambda _key, _value: None, vector_id, form
    )
    assert calls == [True]
