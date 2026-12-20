"""Public NIST CAVP AEAD vectors used as disposable AES transport fixtures only."""

from typing import NamedTuple

from pkcs11_check.raw import types_std as ck


class OrdinaryAeadVector(NamedTuple):
    oracle: str
    kek: bytes
    nonce: bytes
    aad: bytes
    target: bytes
    wrapped: bytes


# Official NIST CAVP block-cipher vectors:
# https://csrc.nist.gov/projects/cryptographic-algorithm-validation-program/cavp-testing-block-cipher-modes
# The known public 16-byte plaintext is imported as the target AES fixture;
# these test values are never used as production keys.
ORDINARY_AEAD_VECTORS = {
    # gcmtestvectors.zip/gcmEncryptExtIV128.rsp, IVlen=96, PTlen=AADlen=Taglen=128,
    # Count 0. CKM_AES_GCM ordinary transport appends the tag.
    ck.CKM_AES_GCM: OrdinaryAeadVector(
        "nist-cavp-gcm-extiv128-count0-ordinary-transport",
        bytes.fromhex("c939cc13397c1d37de6ae0e1cb7c423c"),
        bytes.fromhex("b3d8cc017cbb89b39e0f67e2"),
        bytes.fromhex("24825602bd12a984e0092d3e448eda5f"),
        bytes.fromhex("c3b3c41f113a31b73d9a5cd432103069"),
        bytes.fromhex("93fe7d9e9bfd10348a5606e5cafa73540032a1dc85f1c9786925a2e71d8272dd"),
    ),
    # ccmtestvectors.zip/VPT128.rsp, Alen=32, Nlen=13, Tlen=Plen=16, Count 160.
    ck.CKM_AES_CCM: OrdinaryAeadVector(
        "nist-cavp-ccm-vpt128-count160-ordinary-transport",
        bytes.fromhex("70010ed90e6186ecad41f0d3c7c42ff8"),
        bytes.fromhex("a5f4f4986e98472965f5abcc4b"),
        bytes.fromhex("3fec0e5cc24d67139437cbc8112414fc8daccd1a94b49a4c76e2d39303547317"),
        bytes.fromhex("be322f58efa7f8c68a635e0b9cce77f2"),
        bytes.fromhex("8e4425ae573974f0f0693a188b525812eef08e3fb15f4227e0d989a4d587a8cf"),
    ),
}
