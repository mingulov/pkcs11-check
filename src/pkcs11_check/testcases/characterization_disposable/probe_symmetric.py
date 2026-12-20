"""Public known answers for block and stream ciphers and non-HMAC authenticators."""

import hmac
from dataclasses import dataclass
from typing import Literal

import pytest
from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
from cryptography.hazmat.primitives import cmac
from cryptography.hazmat.primitives.ciphers import algorithms
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.poly1305 import Poly1305

from pkcs11_check.raw import types_std as ck
from pkcs11_check.raw.pack import PackedMechanism, mech_bytes, mech_simple, mech_ulong
from pkcs11_check.raw.pack_mechanisms import mech_chacha20, mech_ctr, mech_gcm
from pkcs11_check.raw.recipes import import_secret_key
from pkcs11_check.testcases.characterization._measure import (
    RecordProperty,
    not_attempted,
    public_vector_or_skip,
)
from pkcs11_check.testcases.characterization_disposable._cipher import cipher_once
from pkcs11_check.testcases.characterization_disposable._crypto import (
    CryptoObservation,
    OwnedObjects,
)
from pkcs11_check.testcases.characterization_disposable._crypto import (
    disposable_objects as disposable_objects,
)
from pkcs11_check.testcases.characterization_disposable.probe_cipher_modes import _positive_vector
from pkcs11_check.testcases.characterization_disposable.probe_sign import sign_and_check
from pkcs11_check.testcases.characterization_disposable.probe_verify import verify_positive

# The keys and inputs in this file are fixed public interoperability fixtures.
# Include a full XTS key and record its actual width, not the half-key identifier.
_CIPHER_VECTORS = {
    "aes_ofb": "aes_ofb_128_32bytes",
    "aes_cfb8": "aes_cfb8_128_32bytes",
    "aes_cfb64": "aes_cfb64_128_32bytes",
    "aes_cfb128": "aes_cfb128_128_32bytes",
    "aes_xts": "aes_xts_128_32bytes",
    "camellia_cbc": "camellia_cbc_128_2blocks",
    "camellia_ecb": "camellia_ecb_128_2blocks",
    "camellia_cbc_pad": "camellia_cbc_pad_128_31bytes",
    "aria_cbc": "aria_cbc_128",
    "aria_ecb": "aria_ecb_128",
    "aria_cbc_pad": "aria_cbc_pad_128_31bytes",
    **{
        f"{family}_{mode}": f"{family}_{mode}_{bits}_2blocks"
        for family, bits in (("des", 64), ("des3", 192))
        for mode in ("ecb", "cbc")
    },
    "des_cbc_pad": "des_cbc_pad_64_15bytes",
    "des3_cbc_pad": "des3_cbc_pad_192_15bytes",
}
# OpenSSL enc -<mode> -nopad over bytes 0..31, key bytes 0..15, IV bytes 16..31.
_EXTRA_CIPHERS = {
    "aes_cfb1": "3edcf7ef3884a31405c4398989984656e4caf6cb47362ba4136f1018f2bd4660",
    "camellia_ctr": "ef52c785d52c517acfdd123172f8f405a46097e672bb7bf4466bcaa2debc9fff",
}
CIPHERS = (*_CIPHER_VECTORS, *_EXTRA_CIPHERS, "chacha20")
_MAC_VECTORS = {
    **{
        f"{family}_mac": f"{family}_mac_{bits}_half_block"
        for family, bits in (("des", 64), ("des3", 192), ("camellia", 128), ("aria", 128))
    },
    **{
        f"{family}_mac_general": f"{family}_mac_general_{bits}_full_block"
        for family, bits in (("des", 64), ("des3", 192), ("camellia", 128), ("aria", 128))
    },
    "des3_cmac": "des3_cmac_192_23bytes",
    "des3_cmac_general": "des3_cmac_general_192_23bytes_full_block",
}
MACS = (
    *_MAC_VECTORS,
    "aes_mac",
    "aes_mac_general",
    "aes_cmac",
    "aes_cmac_general",
    "aes_gmac",
    "aes_gmac_iv",
    "poly1305",
)


@dataclass(frozen=True)
class _Answer:
    key: bytes
    message: bytes
    answer: bytes
    mechanism: ck.CKM
    key_type: ck.CKK
    packed: PackedMechanism
    mode: str
    oracle: str
    check_method: Literal["known_answer", "independent_implementation"]
    iv_length: int = 0


def _identity(name: str) -> tuple[ck.CKM, ck.CKK]:
    family = "aes_xts" if name == "aes_xts" else name.split("_")[0]
    symbol = "aes_gmac" if name == "aes_gmac_iv" else name
    return getattr(ck, "CKM_" + symbol.upper()), getattr(ck, "CKK_" + family.upper())


def _cipher(name: str) -> _Answer:
    mechanism, key_type = _identity(name)
    if name in _EXTRA_CIPHERS:
        iv = bytes(range(16, 32))
        packed = (
            mech_ctr(mechanism, bits=128, cb=iv)
            if name == "camellia_ctr"
            else mech_bytes(mechanism, iv)
        )
        mode = "ctr-counter128" if name == "camellia_ctr" else "cfb1"
        return _Answer(
            bytes(range(16)),
            bytes(range(32)),
            bytes.fromhex(_EXTRA_CIPHERS[name]),
            mechanism,
            key_type,
            packed,
            mode,
            "openssl-" + name,
            "known_answer",
            len(iv),
        )
    if name == "chacha20":
        # The packaged IETF AEAD vector's ciphertext (no tag) starts at block 1.
        row = _positive_vector("chacha20_poly1305", "chacha20_poly1305_256_with_aad")
        iv = bytes.fromhex(row["params"]["iv_hex"])
        assert len(iv) == 12
        mode = "nonce96-counter32-le-1"
        packed = mech_chacha20(mechanism, iv, counter=1)
    else:
        row = _positive_vector(name, _CIPHER_VECTORS[name])
        iv = bytes.fromhex(row["params"].get("iv_hex", ""))
        mode = name.partition("_")[2]
        packed = mech_bytes(mechanism, iv) if iv else mech_simple(mechanism)
    return _Answer(
        bytes.fromhex(row["key_hex"]),
        bytes.fromhex(row["plaintext_hex"]),
        bytes.fromhex(row["ciphertext_hex"]),
        mechanism,
        key_type,
        packed,
        mode,
        "bundled-" + row["id"],
        "known_answer",
        len(iv),
    )


def _mac(name: str) -> _Answer:
    mechanism, key_type = _identity(name)
    method: Literal["known_answer", "independent_implementation"] = "known_answer"
    if name in _MAC_VECTORS:
        row = _positive_vector(name, _MAC_VECTORS[name])
        msg = bytes.fromhex(row["input_hex"])
        key = bytes.fromhex(row["key_hex"])
        tag = bytes.fromhex(row["mac_hex"])
        if name.endswith("_general"):
            assert len(tag) == row["params"]["mac_len"]
        oracle = "bundled-" + row["id"]
    elif name.startswith("aes_mac"):
        # With one complete block, the zero-IV CBC-MAC is the ECB answer.
        row = _positive_vector("aes_ecb", "aes_ecb_128_2blocks")
        key = bytes.fromhex(row["key_hex"])
        msg = bytes.fromhex(row["plaintext_hex"])[:16]
        tag = bytes.fromhex(row["ciphertext_hex"])[: 16 if name.endswith("_general") else 8]
        oracle = "bundled-aes-ecb-first-block-mac"
    else:
        msg = b"Profile public authentication input"
        key = bytes(range(32 if name == "poly1305" else 16))
        oracle = "host-" + name
        method = "independent_implementation"
        if name.startswith("aes_gmac"):
            iv = bytes(range(12))
            tag = AESGCM(key).encrypt(iv, b"", msg)
            packed = (
                mech_bytes(mechanism, iv)
                if name == "aes_gmac_iv"
                else mech_gcm(mechanism, iv, tag_bits=128)
            )
            return _Answer(
                key,
                msg,
                tag,
                mechanism,
                key_type,
                packed,
                "iv-bytes" if name == "aes_gmac_iv" else "gcm-params",
                oracle,
                method,
                len(iv),
            )
        if name == "poly1305":
            tag = Poly1305.generate_tag(key, msg)
        else:
            mac = cmac.CMAC(algorithms.AES(key))
            mac.update(msg)
            tag = mac.finalize()[: 12 if name.endswith("_general") else 16]
    general = name.endswith("_general")
    packed = mech_ulong(mechanism, len(tag)) if general else mech_simple(mechanism)
    return _Answer(
        key,
        msg,
        tag,
        mechanism,
        key_type,
        packed,
        "general" if general else "fixed",
        oracle,
        method,
    )


def _import(objects: OwnedObjects, case: _Answer, usage: int) -> int:
    s = objects.session
    return import_secret_key(
        s.raw,
        s.sh,
        case.key_type,
        case.key,
        {
            ck.CKA_TOKEN: False,
            ck.CKA_PRIVATE: False,
            ck.CKA_SENSITIVE: True,
            ck.CKA_EXTRACTABLE: False,
            usage: True,
        },
    )


@pytest.mark.parametrize("name", CIPHERS)
@pytest.mark.parametrize("direction", ("encrypt", "decrypt"))
def test_symmetric_positive(
    disposable_objects: OwnedObjects, record_property: RecordProperty, name: str, direction: str
) -> None:
    _measure_cipher(disposable_objects, record_property, name, direction, extra_block=False)


@pytest.mark.parametrize("name", tuple(name for name in CIPHERS if name.endswith("_cbc_pad")))
def test_padded_encryption_upper_bound(
    disposable_objects: OwnedObjects, record_property: RecordProperty, name: str
) -> None:
    """Independently test one extra block of capacity without changing the input."""
    _measure_cipher(disposable_objects, record_property, name, "encrypt", extra_block=True)


def _measure_cipher(
    disposable_objects: OwnedObjects,
    record_property: RecordProperty,
    name: str,
    direction: str,
    *,
    extra_block: bool,
) -> None:
    s = disposable_objects.session
    enc = direction == "encrypt"
    operation = "C_Encrypt" if enc else "C_Decrypt"
    case = public_vector_or_skip(
        lambda: _cipher(name), record_property, operation, _identity(name)[0]
    )
    data, expected = (case.message, case.answer) if enc else (case.answer, case.message)
    capacity = max(len(data), len(expected)) + (case.iv_length if extra_block else 0)
    obs = CryptoObservation(
        operation,
        case.mechanism,
        {
            "check_method": case.check_method,
            "key_type": str(case.key_type),
            "key_bits": len(case.key) * 8,
            "key_usage": direction,
            "message_length": len(case.message),
            "input_length": len(data),
            "mode": case.mode,
            "iv_length": case.iv_length,
            "output_capacity": capacity,
            "output_buffer": "extra_block" if extra_block else "known_length_upper_bound",
        },
        case.oracle,
        record_property,
        import_key_encoding=str(case.key_type),
    )
    obs.no_operation_if_unadvertised(s)
    key = obs.import_handle(
        disposable_objects,
        lambda: _import(disposable_objects, case, ck.CKA_ENCRYPT if enc else ck.CKA_DECRYPT),
    )
    cipher_once(s, obs, key, case.packed, data, capacity, lambda actual: actual == expected)


@pytest.mark.parametrize("name", MACS)
@pytest.mark.parametrize("direction", ("sign", "verify"))
def test_block_mac_positive(
    disposable_objects: OwnedObjects, record_property: RecordProperty, name: str, direction: str
) -> None:
    signing = direction == "sign"
    operation = "C_Sign" if signing else "C_Verify"
    mechanism = _identity(name)[0]
    try:
        case = public_vector_or_skip(lambda: _mac(name), record_property, operation, mechanism)
    except UnsupportedAlgorithm:
        not_attempted(record_property, operation, mechanism, "single", "host_oracle_unavailable")
    obs = CryptoObservation(
        operation,
        case.mechanism,
        {
            "check_method": case.check_method,
            "key_type": str(case.key_type),
            "key_usage": direction,
            "key_bits": len(case.key) * 8,
            "message_length": len(case.message),
            "iv_length": case.iv_length,
            "tag_bits": len(case.answer) * 8,
            "mode": case.mode,
            "output_buffer": "single_known_capacity" if signing else "external_tag",
        },
        case.oracle,
        record_property,
        import_key_encoding=str(case.key_type),
    )
    obs.no_operation_if_unadvertised(disposable_objects.session)

    def create() -> int:
        return _import(disposable_objects, case, ck.CKA_SIGN if signing else ck.CKA_VERIFY)

    def check(actual: bytes) -> None:
        if not hmac.compare_digest(actual, case.answer):
            raise InvalidSignature

    if signing:
        sign_and_check(
            disposable_objects, obs, create, case.packed, case.message, len(case.answer), check
        )
    else:
        verify_positive(disposable_objects, obs, create, case.packed, case.message, case.answer)
