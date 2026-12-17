"""Pin NIST's one- and two-compression-block SHA-2 examples at the packaged input."""

from __future__ import annotations

import hashlib
import json

import pytest

from pkcs11_check.testcases.data import KAT_DIR

# NIST Cryptographic Standards and Guidelines examples, SHA{bits}.pdf:
# "One Block Message Sample" and "Two Block Message Sample". These are
# compression blocks after padding, not counts of C_DigestUpdate calls.
_NIST = (
    "https://csrc.nist.gov/CSRC/media/Projects/Cryptographic-Standards-and-Guidelines/"
    "documents/examples/"
)
_MEDIUM = b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"
_LONG = (
    b"abcdefghbcdefghicdefghijdefghijkefghijklfghijklmghijklmn"
    b"hijklmnoijklmnopjklmnopqklmnopqrlmnopqrsmnopqrstnopqrstu"
)
_ANSWERS = {
    224: (
        "23097d223405d8228642a477bda255b32aadbce4bda0b3f7e36c9da7",
        "75388b16512776cc5dba5da1fd890150b0c6455cb4f58b1952522525",
    ),
    256: (
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
        "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1",
    ),
    384: (
        "cb00753f45a35e8bb5a03d699ac65007272c32ab0eded163"
        "1a8b605a43ff5bed8086072ba1e7cc2358baeca134c825a7",
        "09330c33f71147e83d192fc782cd1b4753111b173b3b05d2"
        "2fa08086e3b0f712fcc7c71a557e2db966c3e9fa91746039",
    ),
    512: (
        "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a"
        "2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f",
        "8e959b75dae313da8cf4f72814fc143f8f7779c6eb9f7fa17299aeadb6889018"
        "501d289e4900f7e4331b99dec4b5433ac7d329eeb6dd26545e96e55b874be909",
    ),
}


@pytest.mark.parametrize("bits", _ANSWERS)
def test_packaged_sha2_known_answers(bits: int) -> None:
    data = json.loads((KAT_DIR / f"sha{bits}.json").read_text(encoding="utf-8"))
    rows = data["vectors"]
    assert data["algorithm"] == f"SHA-{bits}"
    assert len({row["digest"][:16] for row in rows}) == len(rows)
    by_message = {bytes.fromhex(row["msg"]): row for row in rows}
    assert len(by_message) == len(rows)
    assert b"" in by_message
    if bits == 512:
        assert _MEDIUM in by_message  # Existing extra control: still ONE padded block.
    for message, row in by_message.items():
        assert len(bytes.fromhex(row["digest"])) * 8 == bits
        assert hashlib.new(f"sha{bits}", message).hexdigest() == row["digest"]

    longer = _MEDIUM if bits <= 256 else _LONG
    one, two = _ANSWERS[bits]
    assert by_message[b"abc"]["digest"] == one
    assert by_message[longer]["digest"] == two
    assert data["examples_url"] == f"{_NIST}SHA{bits}.pdf"
    block = 64 if bits <= 256 else 128
    for n, name, message in ((1, "One", b"abc"), (2, "Two", longer)):
        # FIPS 180-4 sections 5.1.1 and 5.1.2: one bit, zero-fill and a
        # 64- or 128-bit length field, rounded up to a whole block.
        assert (len(message) + block // 8 + block) // block == n
        assert by_message[message]["source"] == f"NIST SHA{bits}.pdf: {name} Block Message Sample"
