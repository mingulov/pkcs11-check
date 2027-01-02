"""The key derivation functions of X9.42 give the published values."""

from __future__ import annotations

import hashlib
import json

import pytest

from pkcs11_check.testcases import _x942_kdf
from pkcs11_check.testcases.data import ACVP_DIR


def test_the_expected_value_of_the_derivation_is_the_one_of_nist() -> None:
    """Every SHA-1 concatenation case of NIST ACVP, with and without other data."""
    folder = ACVP_DIR / "kdf-components-ansix9.42-1.0"
    if not (folder / "prompt.json").is_file():
        pytest.skip("the ACVP data is not here")
    asked, answers = (
        json.loads((folder / name).read_text(encoding="utf-8"))["testGroups"]
        for name in ("prompt.json", "expectedResults.json")
    )
    keys = {(g["tgId"], t["tcId"]): t["derivedKey"] for g in answers for t in g["tests"]}
    seen = set()
    for group in asked:
        if (group["kdfType"], group["hashAlg"]) != ("concatenation", "SHA-1"):
            continue
        for case in group["tests"]:
            other = bytes.fromhex(case.get("otherInfo") or "")
            made = _x942_kdf.concatenation(bytes.fromhex(case["zz"]), other, case["keyLen"] // 8)
            assert made == bytes.fromhex(keys[group["tgId"], case["tcId"]])
            seen.add(bool(other))
    assert seen == {True, False}


def test_the_key_with_asn1_is_the_one_of_rfc_2631() -> None:
    """RFC 2631, 2.1.6: 192 bits for Triple-DES key wrap. The second block only counts on."""
    wrap_3des, secret = "1.2.840.113549.1.9.16.3.6", bytes(range(20))
    info = bytes.fromhex("301d3013060b2a864886f70d0109100306040400000001a2060404000000c0")
    assert _x942_kdf.asn1_other_info(24, algorithm=wrap_3des) == info
    first = bytes.fromhex("a09661392376f7044d9052a397883246b67f5f1e")
    next_info = info.replace(b"\0\0\0\1", b"\0\0\0\2")
    second = hashlib.sha1(secret + next_info, usedforsecurity=False).digest()
    assert _x942_kdf.asn1(secret, 24, algorithm=wrap_3des) == first + second[:4]
