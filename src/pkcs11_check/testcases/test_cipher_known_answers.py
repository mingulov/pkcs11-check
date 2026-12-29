"""Published values for block ciphers and stream ciphers, in one part and in several.

Three groups: the examples of the standards themselves, the counter modes at the places where a
counter carries or ends, and authenticated encryption with the data in parts.
"""

from __future__ import annotations

from collections.abc import Callable, Iterator
from dataclasses import dataclass
from typing import Any, Literal

import pytest
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.keywrap import aes_key_wrap

from pkcs11_check.classification import xfail_as
from pkcs11_check.raw.nonce_units import WRONG_LENGTH_RVS
from pkcs11_check.raw.pack import PackedMechanism, mech_bytes, mech_simple
from pkcs11_check.raw.pack_mechanisms import (
    mech_chacha20,
    mech_chacha20_poly1305,
    mech_ctr,
    mech_gcm,
)
from pkcs11_check.raw.recipes import (
    decrypt_multipart,
    decrypt_single,
    destroy_quietly,
    encrypt_multipart,
    encrypt_single,
    sign_multipart,
)
from pkcs11_check.raw.rv import CkrAssertionError, ckr_name, expect_rv
from pkcs11_check.raw.types_std import (
    CKA_DECRYPT,
    CKA_ENCRYPT,
    CKA_EXTRACTABLE,
    CKA_SENSITIVE,
    CKA_SIGN,
    CKA_TOKEN,
    CKK_AES,
    CKK_ARIA,
    CKK_CAMELLIA,
    CKK_CHACHA20,
    CKK_DES,
    CKK_DES3,
    CKM_AES_CBC,
    CKM_AES_CBC_PAD,
    CKM_AES_CFB8,
    CKM_AES_CFB128,
    CKM_AES_CMAC,
    CKM_AES_CTR,
    CKM_AES_ECB,
    CKM_AES_GCM,
    CKM_AES_KEY_WRAP_PKCS7,
    CKM_AES_OFB,
    CKM_ARIA_ECB,
    CKM_CAMELLIA_ECB,
    CKM_CHACHA20,
    CKM_CHACHA20_POLY1305,
    CKM_DES3_ECB,
    CKM_DES_CBC,
    CKM_DES_ECB,
    CKR_DATA_LEN_RANGE,
    CKR_ENCRYPTED_DATA_LEN_RANGE,
    CKR_OK,
    CKR_OPERATION_NOT_INITIALIZED,
)
from pkcs11_check.testcases._known_answers import nonce_choice, without_an_answer
from pkcs11_check.testcases.conftest import (
    AEAD_CHANGED_DATA_RVS,
    assert_correct,
    classify_negative_rv,
    import_secret_key_negotiated,
    reject_or_classify,
)

pytestmark = pytest.mark.kat


@dataclass(frozen=True)
class CipherCase:
    """One key, one plaintext and its ciphertext (with the tag at the end, if there is one)."""

    name: str
    source: str
    mechanism: int
    key_type: int
    key: bytes
    parameter: Callable[[], PackedMechanism]
    plaintext: bytes
    ciphertext: bytes
    #: What of the parameter a token need not take, see `without_an_answer`.
    choice: str | None = None


def _hex(text: str) -> bytes:
    return bytes.fromhex(text)


_SP800_38A_KEY = _hex("2b7e151628aed2a6abf7158809cf4f3c")
_SP800_38A_TEXT = _hex(
    "6bc1bee22e409f96e93d7e117393172aae2d8a571e03ac9c9eb76fac45af8e51"
    "30c81c46a35ce411e5fbc1191a0a52eff69f2445df4f9b17ad2b417be66c3710"
)
_SP800_38A_IV = bytes(range(16))


def _sp800_38a(name: str, mechanism: int, ciphertext: str) -> CipherCase:
    def parameter() -> PackedMechanism:
        if mechanism == CKM_AES_ECB:
            return mech_simple(mechanism)
        if mechanism == CKM_AES_CTR:
            return mech_ctr(mechanism, cb=bytes(range(0xF0, 0x100)))
        return mech_bytes(mechanism, _SP800_38A_IV)

    expected = _hex(ciphertext)
    return CipherCase(
        name,
        "NIST SP 800-38A appendix F",
        mechanism,
        CKK_AES,
        _SP800_38A_KEY,
        parameter,
        _SP800_38A_TEXT[: len(expected)],
        expected,
    )


def _one_block(
    name: str, source: str, mechanism: int, key_type: int, key: str, text: str, ciphertext: str
) -> CipherCase:
    return CipherCase(
        name,
        source,
        mechanism,
        key_type,
        _hex(key),
        lambda: mech_simple(mechanism),
        _hex(text),
        _hex(ciphertext),
    )


CMAC_OF_40_BYTES = _hex("dfa66747de9ae63030ca32611497c827")

_CAMELLIA_KEY = "0123456789abcdeffedcba987654321000112233445566778899aabbccddeeff"
_ARIA_KEY = bytes(range(32)).hex()
_ARIA_TEXT = "00112233445566778899aabbccddeeff"
_DES_KEY, _DES_TEXT = "0123456789abcdef", b"Now is the time for all "

PUBLISHED = (
    _sp800_38a(
        "AES-ECB",
        CKM_AES_ECB,
        "3ad77bb40d7a3660a89ecaf32466ef97f5d3d58503b9699de785895a96fdbaaf"
        "43b1cd7f598ece23881b00e3ed0306887b0c785e27e8ad3f8223207104725dd4",
    ),
    _sp800_38a(
        "AES-CBC",
        CKM_AES_CBC,
        "7649abac8119b246cee98e9b12e9197d5086cb9b507219ee95db113a917678b2"
        "73bed6b8e3c1743b7116e69e222295163ff1caa1681fac09120eca307586e1a7",
    ),
    _sp800_38a("AES-CFB8", CKM_AES_CFB8, "3b79424c9c0dd436bace9e0ed4586a4f32b9"),
    _sp800_38a(
        "AES-CFB128",
        CKM_AES_CFB128,
        "3b3fd92eb72dad20333449f8e83cfb4ac8a64537a0b3a93fcde3cdad9f1ce58b"
        "26751f67a3cbb140b1808cf187a4f4dfc04b05357c5d1c0eeac4c66f9ff7f2e6",
    ),
    _sp800_38a(
        "AES-OFB",
        CKM_AES_OFB,
        "3b3fd92eb72dad20333449f8e83cfb4a7789508d16918f03f53c52dac54ed825"
        "9740051e9c5fecf64344f7a82260edcc304c6528f659c77866a510d9c1d6ae5e",
    ),
    _sp800_38a(
        "AES-CTR",
        CKM_AES_CTR,
        "874d6191b620e3261bef6864990db6ce9806f66b7970fdff8617187bb9fffdff"
        "5ae4df3edbd5d35e5b4f09020db03eab1e031dda2fbe03d1792170a0f3009cee",
    ),
    CipherCase(
        "DES-ECB",
        "FIPS 81 table B1",
        CKM_DES_ECB,
        CKK_DES,
        _hex(_DES_KEY),
        lambda: mech_simple(CKM_DES_ECB),
        _DES_TEXT,
        _hex("3fa40e8a984d48156a271787ab8883f9893d51ec4b563b53"),
    ),
    CipherCase(
        "DES-CBC",
        "FIPS 81 table C1",
        CKM_DES_CBC,
        CKK_DES,
        _hex(_DES_KEY),
        lambda: mech_bytes(CKM_DES_CBC, _hex("1234567890abcdef")),
        _DES_TEXT,
        _hex("e5c7cdde872bf27c43e934008c389c0f683788499a7c05f6"),
    ),
    _one_block(
        "TDES-ECB",
        "NIST SP 800-67 appendix B.1",
        CKM_DES3_ECB,
        CKK_DES3,
        "0123456789abcdef23456789abcdef01456789abcdef0123",
        "5468652071756663",
        "a826fd8ce53b855f",
    ),
    *(
        _one_block(
            f"Camellia-{bits}",
            "RFC 3713 appendix A",
            CKM_CAMELLIA_ECB,
            CKK_CAMELLIA,
            _CAMELLIA_KEY[: bits // 4],
            "0123456789abcdeffedcba9876543210",
            ciphertext,
        )
        for bits, ciphertext in (
            (128, "67673138549669730857065648eabe43"),
            (192, "b4993401b3e996f84ee5cee7d79b09b9"),
            (256, "9acc237dff16d76c20ef7c919e3a7509"),
        )
    ),
    *(
        _one_block(
            f"ARIA-{bits}",
            "RFC 5794 appendix A",
            CKM_ARIA_ECB,
            CKK_ARIA,
            _ARIA_KEY[: bits // 4],
            _ARIA_TEXT,
            ciphertext,
        )
        for bits, ciphertext in (
            (128, "d718fbd6ab644c739da95f3be6451778"),
            (192, "26449c1805dbe7aa25a468ce263a9e79"),
            (256, "f92bd7c79fb72e2f2b8f80c1972d24fc"),
        )
    ),
)


def ctr_reference(key: bytes, block: bytes, bits: int, text: bytes) -> bytes:
    """Counter mode from single AES blocks; only the last ``bits`` of the block count."""
    ecb = Cipher(algorithms.AES(key), modes.ECB()).encryptor()  # nosec B305
    start, blocks = int.from_bytes(block, "big"), -(-len(text) // 16)
    high, low = start >> bits << bits, start % 2**bits
    assert low + blocks <= 2**bits, "the counter must not start again"
    stream = b"".join(
        ecb.update((high + low + number).to_bytes(16, "big")) for number in range(blocks)
    )
    return bytes(a ^ b for a, b in zip(text, stream, strict=False))


def _ctr_case(name: str, bits: int, block: str) -> CipherCase:
    counter_block = _hex(block)
    left = 2**bits - int.from_bytes(counter_block, "big") % 2**bits
    text = _SP800_38A_TEXT[: 16 * min(left, 3)]
    return CipherCase(
        name,
        "NIST SP 800-38A section 6.5, from single AES blocks",
        CKM_AES_CTR,
        CKK_AES,
        _SP800_38A_KEY,
        lambda: mech_ctr(CKM_AES_CTR, bits, counter_block),
        text,
        ctr_reference(_SP800_38A_KEY, counter_block, bits, text),
    )


_NONCE = "0a1b2c3d4e5f60718293a4b5c6d7e8f9"
#: The counter carries out of so many bytes, or its last value is used.
AES_CTR = (
    *(
        _ctr_case(f"AES-CTR-carry-{size}", 128, _NONCE[: 2 * (15 - size)] + "7e" + "ff" * size)
        for size in (1, 2, 3, 4, 8, 12, 15)
    ),
    _ctr_case("AES-CTR-32-bits-to-the-end", 32, _NONCE[:24] + "fffffffe"),
    _ctr_case("AES-CTR-128-bits-to-the-end", 128, "ff" * 16),
)


def _chacha20_case(
    name: str, nonce: bytes, counter: int, counter_bits: Literal[32, 64]
) -> CipherCase:
    """Two blocks, each made alone with `cryptography`, so no counter has to carry there."""
    text = _SP800_38A_TEXT * 2

    def block(number: int) -> bytes:
        start = (counter + number).to_bytes(counter_bits // 8, "little") + nonce
        cipher = Cipher(algorithms.ChaCha20(bytes(32), start), None).encryptor()
        return cipher.update(text[64 * number : 64 * (number + 1)])

    return CipherCase(
        name,
        "ChaCha20 of `cryptography`",
        CKM_CHACHA20,
        CKK_CHACHA20,
        bytes(32),
        lambda: mech_chacha20(CKM_CHACHA20, nonce, counter, counter_bits),
        text,
        block(0) + block(1),
        nonce_choice(CKM_CHACHA20, 8 * len(nonce)),
    )


#: More of them, also for XChaCha20: ``wycheproof/test_wycheproof_chacha_counter.py``.
CHACHA20 = (
    _chacha20_case("ChaCha20-32-bits-to-the-end", bytes(12), 2**32 - 2, 32),
    _chacha20_case("ChaCha20-original-carry-32", bytes(range(8)), 2**32 - 1, 64),
)
COUNTERS = (*AES_CTR, *CHACHA20)

_GCM_AAD = _hex("feedfacedeadbeeffeedfacedeadbeefabaddad2")
_CHACHA_AAD = _hex("50515253c0c1c2c3c4c5c6c7")
AEAD = (
    CipherCase(
        "AES-GCM",
        "GCM specification (McGrew and Viega) test case 16",
        CKM_AES_GCM,
        CKK_AES,
        _hex("feffe9928665731c6d6a8f9467308308" * 2),
        lambda: mech_gcm(CKM_AES_GCM, _hex("cafebabefacedbaddecaf888"), aad=_GCM_AAD),
        _hex(
            "d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a72"
            "1c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b39"
        ),
        _hex(
            "522dc1f099567d07f47f37a32a84427d643a8cdcbfe5c0c97598a2bd2555d1aa"
            "8cb08e48590dbb3da7b08b1056828838c5f61e6393ba7a0abcc9f662"
            "76fc6ece0f4e1768cddf8853bb2d551b"
        ),
    ),
    CipherCase(
        "ChaCha20-Poly1305",
        "RFC 8439 section 2.8.2",
        CKM_CHACHA20_POLY1305,
        CKK_CHACHA20,
        bytes(range(0x80, 0xA0)),
        lambda: mech_chacha20_poly1305(
            CKM_CHACHA20_POLY1305, _hex("070000004041424344454647"), _CHACHA_AAD
        ),
        b"Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the "
        b"future, sunscreen would be it.",
        _hex(
            "d31a8d34648e60db7b86afbc53ef7ec2a4aded51296e08fea9e2b5a736ee62d6"
            "3dbea45e8ca9671282fafb69da92728b1a71de0a9e060b2905d6a5b67ecd3b36"
            "92ddbd7f2d778b8c9803aee328091b58fab324e4fad675945585808b4831d7bc"
            "3ff4def08e4b7a9de576d26586cec64b61161ae10b594f09e26a7e902ecbd0600691"
        ),
    ),
)


def _wrapped_with_pkcs7(size: int) -> CipherCase:
    """PKCS #7 padding to 8 bytes, then the key wrap of RFC 3394 section 2.2.1."""
    text = _SP800_38A_TEXT[:size]
    padding = 8 - size % 8
    return CipherCase(
        f"AES-KEY-WRAP-PKCS7-{size}",
        "PKCS#11 v3.2 section 6.16 and RFC 3394, with `cryptography`",
        CKM_AES_KEY_WRAP_PKCS7,
        CKK_AES,
        _SP800_38A_KEY,
        lambda: mech_simple(CKM_AES_KEY_WRAP_PKCS7),
        text,
        aes_key_wrap(_SP800_38A_KEY, text + bytes([padding]) * padding),
    )


#: The second case has whole blocks, so the padding is one more.
OTHERS = (
    _wrapped_with_pkcs7(20),
    _wrapped_with_pkcs7(32),
    CipherCase(
        "XChaCha20-Poly1305",
        "draft-irtf-cfrg-xchacha-03 appendix A.3.1",
        CKM_CHACHA20_POLY1305,
        CKK_CHACHA20,
        bytes(range(0x80, 0xA0)),
        lambda: mech_chacha20_poly1305(
            CKM_CHACHA20_POLY1305, bytes(range(0x40, 0x58)), _CHACHA_AAD
        ),
        AEAD[1].plaintext,
        _hex(
            "bd6d179d3e83d43b9576579493c0e939572a1700252bfaccbed2902c21396cbb"
            "731c7f1b0b4aa6440bf3a82f4eda7e39ae64c6708c54c216cb96b72e1213b452"
            "2f8c9ba40db5d945b11b69b982c1bb9e3f3fac2bc369488f76b2383565d3fff9"
            "21f9664c97637da9768812f615c68b13b52ec0875924c1c7987947deafd8780acf49"
        ),
        nonce_choice(CKM_CHACHA20_POLY1305, 192),
    ),
)

#: The text of SP 800-38A without its last 4 bytes, so that there is something to pad.
AES_CBC_PAD = CipherCase(
    "AES-CBC-PAD",
    "NIST SP 800-38A appendix F, with the padding of PKCS #7",
    CKM_AES_CBC_PAD,
    CKK_AES,
    _SP800_38A_KEY,
    lambda: mech_bytes(CKM_AES_CBC_PAD, _SP800_38A_IV),
    _SP800_38A_TEXT[:60],
    _hex(
        "7649abac8119b246cee98e9b12e9197d5086cb9b507219ee95db113a917678b2"
        "73bed6b8e3c1743b7116e69e222295162c509bd396148c7ce205978abae9ee61"
    ),
)
#: The modes of AES without a tag, and CBC with padding.
IN_PARTS = (*(case for case in PUBLISHED if case.key_type == CKK_AES), AES_CBC_PAD)
#: Below, at and above the size of a block. A text of 64 bytes always has more than two parts.
PART_SIZES = (1, 15, 16, 17)


def _changed_messages() -> Iterator[tuple[CipherCase, str, bytes]]:
    """Messages that a module must refuse, with what is wrong with each."""
    for case in AEAD:
        sealed = case.ciphertext
        yield case, "a changed tag", sealed[:-1] + bytes([sealed[-1] ^ 1])
        yield case, "changed text", bytes([sealed[0] ^ 1]) + sealed[1:]
    # In CBC mode, a change of the block before the last one changes the same bits of the last.
    case = AES_CBC_PAD
    sealed, padding = case.ciphertext, 16 - len(case.plaintext) % 16
    message = sealed[:-17] + bytes([sealed[-17] ^ padding]) + sealed[-16:]
    yield case, "padding of 0 bytes", message


CHANGED = tuple(_changed_messages())

_Cipher = Callable[[Any, int, PackedMechanism, bytes], bytes]


def _in_one_part(function: Callable[..., bytes]) -> _Cipher:
    return lambda rs, key, parameter, data: function(
        rs.raw, rs.sh, key, parameter.ck.mechanism, data, mech_param=parameter
    )


def _in_parts(function: Callable[..., bytes], size: int, **more: int) -> _Cipher:
    return lambda rs, key, parameter, data: function(
        rs.raw,
        rs.sh,
        key,
        parameter.ck.mechanism,
        [data[at : at + size] for at in range(0, len(data), size)],
        mech_param=parameter,
        **more,
    )


def _import_key(rs: Any, case: CipherCase) -> int:
    name = str(case.mechanism)
    if not rs.has_mechanism(name.removeprefix("CKM_")):
        pytest.skip(f"{name} not supported")
    return import_secret_key_negotiated(
        rs,
        case.key_type,
        case.key,
        attrs={
            CKA_TOKEN: False,
            CKA_SENSITIVE: False,
            CKA_EXTRACTABLE: True,
            CKA_ENCRYPT: True,
            CKA_DECRYPT: True,
        },
    )


def _check(rs: Any, case: CipherCase, encrypt: _Cipher, decrypt: _Cipher, *refusals: int) -> None:
    """Encrypt and decrypt; ``refusals`` are more codes of a module that cannot do this."""
    key, name = _import_key(rs, case), str(case.mechanism)
    try:
        # Who encrypts with a parameter has to take it for the decryption too.
        for operation, run, data, expected, choice in (
            ("C_Encrypt", encrypt, case.plaintext, case.ciphertext, case.choice),
            ("C_Decrypt", decrypt, case.ciphertext, case.plaintext, None),
        ):
            label = f"{case.name}: {operation}"
            with without_an_answer(label, *refusals, choice=choice):
                result = run(rs, key, case.parameter(), data)
            assert_correct(
                actual=result,
                expected=expected,
                label=label,
                operation=operation,
                mechanism=name,
                source=case.source,
                vector_id=case.name,
            )
    finally:
        destroy_quietly(rs.raw, rs.sh, key)


@pytest.mark.parametrize("case", PUBLISHED, ids=lambda case: case.name)
def test_example_of_the_standard(p11_module_session: Any, case: CipherCase) -> None:
    _check(p11_module_session, case, _in_one_part(encrypt_single), _in_one_part(decrypt_single))


def test_length_of_the_nonce_counts_bits(p11_raw_session: Any) -> None:
    """CK_SALSA20_CHACHA20_POLY1305_PARAMS: ``ulNonceLen`` is the "length of nonce in bits".

    The other tests give a module that counts bytes what it wants, and judge its results. A
    program that follows the standard cannot use such a module, and only this test says so.
    A session of its own, for the operation stays active.
    """
    rs = p11_raw_session
    case = next(each for each in AEAD if each.mechanism == CKM_CHACHA20_POLY1305)
    key, parameter = _import_key(rs, case), case.parameter()
    name, bits = str(case.mechanism), int(parameter.params.ulNonceLen)
    try:
        rv = rs.raw.C_EncryptInit(rs.sh, parameter.byref(), key)
        if rv in WRONG_LENGTH_RVS:
            parameter.params.ulNonceLen = bits // 8
            second = rs.raw.C_EncryptInit(rs.sh, parameter.byref(), key)
            if second == CKR_OK:
                xfail_as(
                    "honest_deviation",
                    kind="metadata",
                    label=f"{name}: length of the nonce",
                    operation="C_EncryptInit",
                    mechanism=name,
                    expected=f"{bits} bits",
                    actual=rv,
                    summary=f"{name} takes the length of the nonce in bytes ({bits // 8}). With "
                    f"{bits}, the length in bits that the standard wants, it is refused: "
                    f"{ckr_name(rv)}",
                )
            if second not in WRONG_LENGTH_RVS:
                rv = second  # beyond the length the module met something else
        with without_an_answer(f"{name} with a nonce of {bits} bits", CKR_DATA_LEN_RANGE):
            expect_rv(rv, CKR_OK, context="C_EncryptInit", operation="C_EncryptInit")
    finally:
        destroy_quietly(rs.raw, rs.sh, key)


@pytest.mark.parametrize("case", OTHERS, ids=lambda case: case.name)
def test_wrap_padding_and_long_nonce(p11_module_session: Any, case: CipherCase) -> None:
    _check(
        p11_module_session,
        case,
        _in_one_part(encrypt_single),
        _in_one_part(decrypt_single),
        CKR_DATA_LEN_RANGE,
        CKR_ENCRYPTED_DATA_LEN_RANGE,
    )


@pytest.mark.parametrize("size", PART_SIZES)
@pytest.mark.parametrize("case", IN_PARTS, ids=lambda case: case.name)
def test_cipher_in_parts(p11_raw_session: Any, case: CipherCase, size: int) -> None:
    """The result of a cipher does not depend on how the caller cuts the data.

    A module that takes only whole blocks in a part says so with a code, and not with wrong bytes.
    A session of its own: such a module may not end the operation that it began.
    """
    _check(
        p11_raw_session,
        case,
        # A buffer for the last call too: other tests ask for its size. A module may return all
        # of its output only there.
        _in_parts(encrypt_multipart, size, final_size_hint=len(case.ciphertext) + 32),
        _in_parts(decrypt_multipart, size, final_size_hint=len(case.ciphertext) + 32),
        CKR_DATA_LEN_RANGE,
        CKR_ENCRYPTED_DATA_LEN_RANGE,
    )


@pytest.mark.parametrize(
    ("case", "what", "message"),
    CHANGED,
    ids=[f"{case.name}-{what.replace(' ', '-')}" for case, what, _message in CHANGED],
)
def test_changed_message_in_parts_is_refused(
    p11_raw_session: Any, case: CipherCase, what: str, message: bytes
) -> None:
    """The check of the tag or of the padding is the work of C_DecryptFinal.

    A session of its own: a module without this may not end the operation that it began.
    """
    rs, name = p11_raw_session, str(case.mechanism)
    key, label = _import_key(rs, case), f"{case.name}: decryption in parts"
    # A module may give no text at all before it has checked the tag.
    decrypt = _in_parts(decrypt_multipart, 16, final_size_hint=len(message) + 16)
    no_parts = CKR_DATA_LEN_RANGE, CKR_ENCRYPTED_DATA_LEN_RANGE, CKR_OPERATION_NOT_INITIALIZED
    try:
        with without_an_answer(label, *no_parts):
            text = decrypt(rs, key, case.parameter(), case.ciphertext)
        assert_correct(
            actual=text,
            expected=case.plaintext,
            label=label,
            operation="C_Decrypt",
            mechanism=name,
            source=case.source,
            vector_id=case.name,
        )
        refused: AssertionError | None = None
        try:
            decrypt(rs, key, case.parameter(), message)
        except CkrAssertionError as exc:
            exc.had_wrong_data()
            refused = exc
        reject_or_classify(
            refused,
            AEAD_CHANGED_DATA_RVS,
            label=f"{label} of a message with {what}",
            kind="crypto",
            operation="C_DecryptFinal",
            mechanism=name,
        )
    finally:
        destroy_quietly(rs.raw, rs.sh, key)


@pytest.mark.parametrize("size", [1, 16, 17])
def test_cmac_in_parts(p11_module_session: Any, size: int) -> None:
    """RFC 4493 example 3, 40 bytes: the last block is not whole."""
    rs = p11_module_session
    if not rs.has_mechanism("AES_CMAC"):
        pytest.skip("CKM_AES_CMAC not supported")
    key = import_secret_key_negotiated(
        rs, CKK_AES, _SP800_38A_KEY, attrs={CKA_TOKEN: False, CKA_SIGN: True}
    )
    text = _SP800_38A_TEXT[:40]
    try:
        with without_an_answer("CKM_AES_CMAC in parts"):
            mac = sign_multipart(
                rs.raw,
                rs.sh,
                key,
                CKM_AES_CMAC,
                [text[at : at + size] for at in range(0, len(text), size)],
            )
    finally:
        destroy_quietly(rs.raw, rs.sh, key)
    assert_correct(
        actual=mac,
        expected=CMAC_OF_40_BYTES,
        label=f"CKM_AES_CMAC in parts of {size} bytes",
        operation="C_Sign",
        mechanism="CKM_AES_CMAC",
        source="RFC 4493 section 4",
        vector_id="example 3",
    )


@pytest.mark.parametrize("case", COUNTERS, ids=lambda case: case.name)
def test_counter_that_carries_or_ends(p11_module_session: Any, case: CipherCase) -> None:
    """A module should take the last value of the counter, but the standard does not say shall."""
    _check(
        p11_module_session,
        case,
        _in_one_part(encrypt_single),
        _in_one_part(decrypt_single),
        CKR_DATA_LEN_RANGE,
        CKR_ENCRYPTED_DATA_LEN_RANGE,
    )


@pytest.mark.parametrize("operation", ["encrypt", "decrypt"])
def test_counter_mode_ends_with_its_counter(p11_module_session: Any, operation: str) -> None:
    """Five blocks with a counter of two bits would use the same key stream twice."""
    rs = p11_module_session
    case = AES_CTR[0]
    key = _import_key(rs, case)
    run = encrypt_single if operation == "encrypt" else decrypt_single
    label = f"CKM_AES_CTR: {operation} more blocks than the counter has values"

    def answer(blocks: int) -> int:
        counter = mech_ctr(CKM_AES_CTR, 2, bytes(16))
        try:
            run(rs.raw, rs.sh, key, CKM_AES_CTR, bytes(16 * blocks), mech_param=counter)
        except CkrAssertionError as exc:
            if blocks > 4:
                exc.had_wrong_data()
            return exc.rv
        return int(CKR_OK)

    try:
        rv = answer(5)
        at_the_end = rv in (CKR_OK, CKR_DATA_LEN_RANGE, CKR_ENCRYPTED_DATA_LEN_RANGE)
        if not at_the_end and answer(1) == rv:
            xfail_as(
                "not_operational",
                label="CKM_AES_CTR with a counter of 2 bits",
                operation=f"C_{operation.capitalize()}",
                mechanism="CKM_AES_CTR",
                actual=rv,
                summary=f"CKM_AES_CTR: {operation} refuses a counter of 2 bits also for one block:"
                f" {ckr_name(rv)}",
            )
    finally:
        destroy_quietly(rs.raw, rs.sh, key)
    classify_negative_rv(
        rv,
        (CKR_DATA_LEN_RANGE, CKR_ENCRYPTED_DATA_LEN_RANGE),
        label=label,
        operation=f"C_{operation.capitalize()}",
        mechanism="CKM_AES_CTR",
    )


@pytest.mark.parametrize("size", [1, 15, 16, 17, 64])
@pytest.mark.parametrize("case", AEAD, ids=lambda case: case.name)
def test_authenticated_encryption_in_parts(
    p11_raw_session: Any, case: CipherCase, size: int
) -> None:
    """Parts below, at and above the block size, with the tag in the last ones.

    A session of its own: a module without this may not end the operation that it began.
    """
    _check(
        p11_raw_session,
        case,
        _in_parts(encrypt_multipart, size),
        _in_parts(decrypt_multipart, size),
        CKR_DATA_LEN_RANGE,
        CKR_OPERATION_NOT_INITIALIZED,
    )
