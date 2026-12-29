"""The shared data of an ECDH derivation in the known answers, for each version of the standard."""

from __future__ import annotations

from types import SimpleNamespace
from typing import Any

import pytest

from pkcs11_check.raw.types_std import CKD_SHA1_KDF, CKD_SHA256_KDF, CKD_SHA256_KDF_SP800
from pkcs11_check.testcases import test_ec_known_answers as known


@pytest.mark.parametrize("version", ["2.40", "3.0", "3.2"])
@pytest.mark.parametrize("wanted", [CKD_SHA1_KDF, CKD_SHA256_KDF, CKD_SHA256_KDF_SP800])
def test_version_2_40_takes_shared_data_only_with_sha1(
    monkeypatch: pytest.MonkeyPatch, wanted: int, version: str
) -> None:
    """v2.40, CK_ECDH1_DERIVE_PARAMS: other functions want a NULL pointer and the length 0."""
    sent: list[dict[str, Any]] = []
    monkeypatch.setattr(known, "_check_ecdh", lambda *_, **given: sent.append(given))
    kdf, function, hash_alg = next(row for row in known.KDFS if row[0] == wanted)
    rs = SimpleNamespace(has_mechanism=lambda *_: True)
    known.test_ecdh_with_a_key_derivation_function(rs, None, version, kdf, function, hash_alg)
    info = b"shared information" if version != "2.40" or wanted == CKD_SHA1_KDF else None
    secret = bytes.fromhex(known.RFC5903["secp256r1"][2])
    assert sent[0]["info"] == info
    assert sent[0]["expected"] == function(hash_alg, 72, info or b"", secret)
