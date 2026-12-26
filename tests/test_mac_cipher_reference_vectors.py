"""Mechanisms with one right output have a known answer, and the bundled ones are published."""

from __future__ import annotations

import pytest

from pkcs11_check.raw import types_std
from pkcs11_check.raw.api import ckm_name
from pkcs11_check.testcases.mechanism_registry import MECHANISM_REGISTRY
from pkcs11_check.testcases.mechanism_vectors import (
    load_positive_vectors,
    vector_row_matches_mechanism,
)

#: mechanism, message, and what the source prints for it. The digests have their own test.
_PUBLISHED_MACS = [
    ("MD5_HMAC_GENERAL", b"Hi There", "9294727a3638bb1c13f48ef8158bfc9d"),
    ("RIPEMD128_HMAC", b"Hi There", "fbf61f9492aa4bbf81c172e84e0734db"),
    ("RIPEMD160_HMAC", b"Hi There", "24cb4bd67d20fc1a5d2ed7732dcc39377f0a5668"),
    ("SHA_1_HMAC_GENERAL", b"Hi There", "b617318655057264e28bc0b6fb378c8ef146be00"),
    ("AES_CMAC", b"", "bb1d6929e95937287fa37d129b756746"),
    (
        "AES_CMAC_GENERAL",
        bytes.fromhex("6bc1bee22e409f96e93d7e117393172a"),
        "070a16b46b4d4144f79bdd9dd04a287c",
    ),
    (
        "AES_MAC_GENERAL",
        bytes.fromhex("6bc1bee22e409f96e93d7e117393172a"),
        "3ad77bb40d7a3660a89ecaf32466ef97",
    ),
    ("AES_XCBC_MAC", b"", "75f0251d528ac01c4573dfd584d79f29"),
    ("AES_XCBC_MAC", bytes(range(3)), "5b376580ae2f19afe7219ceef172756f"),
    ("AES_XCBC_MAC", bytes(range(16)), "d2a246fa349b68a79998a4394ff7a263"),
    ("AES_XCBC_MAC_96", bytes(range(20)), "47f51b4564966215b8985c63"),
    ("POLY1305", b"\xff" * 16, "03" + "00" * 15),
    ("POLY1305", b"\x02" + bytes(15), "03" + "00" * 15),
    ("POLY1305", b"\xfd" + b"\xff" * 15, "fa" + "ff" * 15),
    (
        "POLY1305",
        b"\xff" * 16 + b"\xf0" + b"\xff" * 15 + b"\x11" + bytes(15),
        "05" + "00" * 15,
    ),
    ("POLY1305", b"\xff" * 16 + b"\xfb" + b"\xfe" * 15 + b"\x01" * 16, "00" * 16),
    ("POLY1305", b"Cryptographic Forum Research Group", "a8061dc1305136c6c22b8baf0c0127a9"),
]

#: mechanism, and the start of the ciphertext that the source prints.
_PUBLISHED_CIPHERTEXTS = [
    ("DES_CFB8", "f31fda07011462ee187f43d80a7cd9b5b0d290da6e5b9a87"),
    ("DES_CFB64", "f3096249c7f46e51a69e839b1a92f78403467133898ea622"),
    ("DES_OFB8", "f34a2850c9c64985d684ad96d772e2f243ea499abee8ae95"),
    ("DES_OFB64", "f3096249c7f46e5135f24a242eeb3d3f3d6d5be3255af8c3"),
    ("CAMELLIA_CTR", "d09dc29a8214619a20877c76db1f0b3f"),
    ("CAMELLIA_CTR", "dbf3c78dc08396d4da7c907765bbcb442b8e8e0f31f0dca72c7417e35360e048"),
    ("CAMELLIA_CTR", "b19d1fcdcb75eb882f849ce24d85cf739ce64b2b5c9d73f14f2d5d9dce9889cddf508696"),
    ("CAMELLIA_CTR", "2379399e8a8d2b2b16702fc78b9e9696"),
    ("CAMELLIA_CTR", "7def34f7a5d0e415674b7ffcae67c75dd018b86ff23051e056392a99f35a4ced"),
    ("CAMELLIA_CTR", "5710e556e1487a20b5ac0e73f19e4e7876f37fdc91b1ef4d4dade8e666a64d0ed557ab57"),
    ("CAMELLIA_CTR", "3401f9c8247effcebd6994714c1bbb11"),
    ("CAMELLIA_CTR", "d6c30392246f7808a83c2b22a8839e45e51cd48a1cdf406ebc9cc2d3ab834108"),
    ("CAMELLIA_CTR", "a4da23fce6a5ffaa6d64ae9a0652a42cd161a34b65f9679f75c01f101f71276f15ef0d8d"),
    ("CHACHA20", "6e2e359a2568f98041ba0728dd0d6981e97e7aec1d4360c20a27afccfd9fae0b"),
    ("CHACHA20", "76b8e0ada0f13d90405d6ae55386bd28bdd219b8a08ded1aa836efcc8b770dc7"),
    ("CHACHA20", "9f07e7be5551387a98ba977c732d080d"),
    ("CHACHA20", "c2c64d378cd536374ae204b9ef933fcd"),
    ("CHACHA20", "62e6347f95ed87a45ffae7426f27a1df5fb6911004"),
    ("SALSA20", "45254427290f6bc1ff8b7a06aae9d9625990b66a1533c841ef31de22d772287e"),
]


def _rows(name: str) -> list[dict[str, str]]:
    mechanism = getattr(types_std, f"CKM_{name}")
    file = MECHANISM_REGISTRY[mechanism].vector_file
    assert file, name
    rows = [
        row
        for row in load_positive_vectors(file)
        if vector_row_matches_mechanism(row, int(mechanism))
    ]
    assert rows, name
    return rows


@pytest.mark.parametrize(("name", "message", "mac"), _PUBLISHED_MACS)
def test_the_mac_is_the_published_one(name: str, message: bytes, mac: str) -> None:
    assert mac in {row["mac_hex"] for row in _rows(name) if row["input_hex"] == message.hex()}


@pytest.mark.parametrize(("name", "ciphertext"), _PUBLISHED_CIPHERTEXTS)
def test_the_ciphertext_is_the_published_one(name: str, ciphertext: str) -> None:
    assert any(row["ciphertext_hex"].startswith(ciphertext) for row in _rows(name))


#: MACs with a secret key that this file set does not answer, and where the answer is.
_ANSWERED_ELSEWHERE = {
    # Wycheproof and ACVP.
    "AES_GMAC",
    *(f"SHA3_{size}_HMAC" for size in (224, 256, 384, 512)),
    "SHA512_224_HMAC",
    "SHA512_256_HMAC",
    # test_blake2.py and test_sha512_t.py compute these on the host.
    *(f"BLAKE2B_{size}_HMAC{kind}" for size in (160, 256, 384, 512) for kind in ("", "_GENERAL")),
    "SHA512_T_HMAC",
    "SHA512_T_HMAC_GENERAL",
    # test_gost.py (RFC 7836) and test_otp.py (RFC 4226).
    "GOST28147_MAC",
    "HOTP",
    # test_tls_known_answers.py.
    "SSL3_MD5_MAC",
    "SSL3_SHA1_MAC",
    "TLS12_MAC",
    "TLS_MAC",
}
_WITHOUT_AN_ANSWER = {
    # No published value, and implementations differ in the block size of the HMAC.
    "MD2_HMAC",
    "MD2_HMAC_GENERAL",
    # The PKCS#11 standard does not describe them.
    "TLS10_MAC_CLIENT",
    "TLS10_MAC_SERVER",
    # No free source defines the output or has a value.
    "ACTI",
    "CAST3_MAC",
    "CAST3_MAC_GENERAL",
    "GOSTR3411_HMAC",
    "SECURID",
}


def test_no_mac_is_without_a_known_answer() -> None:
    missing = set()
    for mechanism, config in MECHANISM_REGISTRY.items():
        if config.is_keypair or config.key_type is None or config.vector_file:
            continue
        if config.expected_flags == types_std.CKF_SIGN | types_std.CKF_VERIFY:
            missing.add(ckm_name(mechanism).removeprefix("CKM_"))
    assert missing == _ANSWERED_ELSEWHERE | _WITHOUT_AN_ANSWER


def test_a_second_block_of_salsa20_has_the_next_counter() -> None:
    rows = {row["id"]: row["ciphertext_hex"] for row in _rows("SALSA20")}
    assert rows["SALSA20_two_blocks"][128:] == rows["SALSA20_second_block"]
    # The counter has 64 bits: 2**32 comes after 2**32 - 1, and not 0 again.
    plain = {row["id"]: bytes.fromhex(row["plaintext_hex"]) for row in _rows("SALSA20")}
    text = plain["SALSA20_two_blocks"]
    assert plain["SALSA20_counter_over_32_bits"] == text
    stream_at_0 = _xor(bytes.fromhex(rows["SALSA20_two_blocks"]), text)
    if_it_starts_again = _xor(text[64:], stream_at_0)
    assert rows["SALSA20_counter_over_32_bits"][128:] != if_it_starts_again.hex()


def _xor(one: bytes, other: bytes) -> bytes:
    return bytes(a ^ b for a, b in zip(one, other, strict=False))


def test_the_long_poly1305_text_has_the_printed_tag() -> None:
    rows = {row["id"]: row["mac_hex"] for row in _rows("POLY1305")}
    assert rows["POLY1305_long_text"] == "4541669a7eaaee61e708dc7cbcc5eb62"
