"""Keys and IVs made from a password, compared with a computation by the text of the standards.

The mechanisms with SHA-1 follow PKCS #12 (PKCS#11 v3.2 section 6.38, RFC 7292 appendix B). For
DES with MD2 or MD5 it is PBKDF1 of PKCS #5 (RFC 8018 section 5.1): the first 8 bytes are the
key and the next 8 the IV. The meta-tests confirm both computations with published values.
"""

from __future__ import annotations

import hashlib
from typing import Any

import pytest
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

from pkcs11_check.raw.pack_mechanisms import mech_pbe, mech_pbkdf2
from pkcs11_check.raw.recipes import destroy_quietly
from pkcs11_check.raw.rv import CkrAssertionError
from pkcs11_check.raw.types_std import (
    CKA_CLASS,
    CKA_EXTRACTABLE,
    CKA_KEY_TYPE,
    CKA_SENSITIVE,
    CKA_TOKEN,
    CKA_VALUE_LEN,
    CKK_DES,
    CKK_DES2,
    CKK_DES3,
    CKK_GENERIC_SECRET,
    CKK_RC2,
    CKK_RC4,
    CKM_PBA_SHA1_WITH_SHA1_HMAC,
    CKM_PBE_MD2_DES_CBC,
    CKM_PBE_MD5_DES_CBC,
    CKM_PBE_SHA1_DES2_EDE_CBC,
    CKM_PBE_SHA1_DES3_EDE_CBC,
    CKM_PBE_SHA1_RC2_40_CBC,
    CKM_PBE_SHA1_RC2_128_CBC,
    CKM_PBE_SHA1_RC4_40,
    CKM_PBE_SHA1_RC4_128,
    CKM_PKCS5_PBKD2,
    CKO_SECRET_KEY,
    CKP_PKCS5_PBKD2_HMAC_SHA224,
    CKP_PKCS5_PBKD2_HMAC_SHA256,
    CKP_PKCS5_PBKD2_HMAC_SHA512_224,
    CKP_PKCS5_PBKD2_HMAC_SHA512_256,
    CKR_MECHANISM_PARAM_INVALID,
)
from pkcs11_check.testcases._key_forms import gen_secret_key
from pkcs11_check.testcases._known_answers import check_key_value, without_an_answer
from pkcs11_check.testcases._optional_values import pbkdf2_choice
from pkcs11_check.testcases.conftest import assert_correct, reject_or_classify

pytestmark = [pytest.mark.kat, pytest.mark.key_is_a_means]

#: Longer than one hash and shorter than one block, as a real password is.
PASSWORD = b"correct horse battery staple"
SALT = bytes.fromhex("0a58cf64530d823f")
ITERATIONS = 1000

#: PBKDF1 with MD2, which no library of the tests has. MD2 is slow, so with fewer iterations.
MD2_ITERATIONS = 20
MD2_KEY_AND_IV = bytes.fromhex("7923cb50115eba2ebb4297b3832e5391")


def pkcs12(kind: int, size: int, password: bytes, salt: bytes, iterations: int) -> bytes:
    """PKCS#11 v3.2 section 6.38 with SHA-1; ``kind`` is 1 for a key, 2 for an IV, 3 for a MAC."""
    block_size = 64

    def filled(value: bytes) -> bytes:
        length = -(-len(value) // block_size) * block_size
        return (value * (length // len(value) + 1))[:length] if value else b""

    state, result = filled(salt) + filled(password), b""
    while len(result) < size:
        digest = bytes([kind]) * block_size + state
        for _ in range(iterations):
            digest = hashlib.sha1(digest, usedforsecurity=False).digest()
        result += digest
        added = int.from_bytes(filled(digest)[:block_size], "big") + 1
        blocks = (state[at : at + block_size] for at in range(0, len(state), block_size))
        state = b"".join(
            ((int.from_bytes(block, "big") + added) % 2 ** (8 * block_size)).to_bytes(
                block_size, "big"
            )
            for block in blocks
        )
    return result[:size]


def pbkdf1_md5(password: bytes, salt: bytes, iterations: int) -> bytes:
    digest = password + salt
    for _ in range(iterations):
        digest = hashlib.md5(digest, usedforsecurity=False).digest()
    return digest


def _without_parity(value: bytes) -> bytes:
    """A DES key without the parity bits, which mean nothing to the cipher."""
    return bytes(byte & 0xFE for byte in value)


def _unchanged(value: bytes) -> bytes:
    return value


#: Mechanism, type and size of the key, size of the IV.
PKCS12_CASES: tuple[tuple[int, int, int, int | None], ...] = (
    (CKM_PBE_SHA1_DES3_EDE_CBC, CKK_DES3, 24, 8),
    (CKM_PBE_SHA1_DES2_EDE_CBC, CKK_DES2, 16, 8),
    (CKM_PBE_SHA1_RC2_128_CBC, CKK_RC2, 16, 8),
    (CKM_PBE_SHA1_RC2_40_CBC, CKK_RC2, 5, 8),
    (CKM_PBE_SHA1_RC4_128, CKK_RC4, 16, None),
    (CKM_PBE_SHA1_RC4_40, CKK_RC4, 5, None),
    (CKM_PBA_SHA1_WITH_SHA1_HMAC, CKK_GENERIC_SECRET, 20, None),
)


def _name(value: Any) -> str:
    return str(value).removeprefix("CKM_").removeprefix("CKP_PKCS5_PBKD2_")


def _check_pbe(
    rs: Any,
    mechanism: int,
    key_type: int,
    key: bytes,
    iv: bytes | None,
    source: str,
    iterations: int = ITERATIONS,
) -> None:
    name = str(mechanism)
    if not rs.has_mechanism(name.removeprefix("CKM_")):
        pytest.skip(f"{name} not supported")
    parameter = mech_pbe(
        mechanism,
        password=PASSWORD,
        salt=SALT,
        iteration=iterations,
        iv_len=None if iv is None else len(iv),
    )
    attrs = {
        CKA_CLASS: CKO_SECRET_KEY,
        CKA_KEY_TYPE: key_type,
        CKA_TOKEN: False,
        CKA_SENSITIVE: False,
        CKA_EXTRACTABLE: True,
    }
    handle = gen_secret_key(rs.raw, rs.sh, parameter, attrs)
    try:
        if iv is not None:
            assert_correct(
                actual=parameter.buffer_bytes("init_vector"),
                expected=iv,
                label=f"{name}: IV",
                operation="C_GenerateKey",
                mechanism=name,
                source=source,
                vector_id=name,
            )
        check_key_value(
            rs,
            handle,
            key,
            mechanism=name,
            source=source,
            vector_id=name,
            operation="C_GenerateKey",
            as_compared=_without_parity
            if key_type in (CKK_DES, CKK_DES2, CKK_DES3)
            else _unchanged,
        )
    finally:
        destroy_quietly(rs.raw, rs.sh, handle)


@pytest.mark.parametrize(
    ("mechanism", "key_type", "size", "iv_size"),
    PKCS12_CASES,
    ids=[_name(case[0]) for case in PKCS12_CASES],
)
def test_key_and_iv_of_pkcs12(
    p11_module_session: Any, mechanism: int, key_type: int, size: int, iv_size: int | None
) -> None:
    kind = 3 if mechanism == CKM_PBA_SHA1_WITH_SHA1_HMAC else 1
    _check_pbe(
        p11_module_session,
        mechanism,
        key_type,
        pkcs12(kind, size, PASSWORD, SALT, ITERATIONS),
        None if iv_size is None else pkcs12(2, iv_size, PASSWORD, SALT, ITERATIONS),
        "PKCS#11 v3.2 section 6.38 (PKCS #12)",
    )


@pytest.mark.parametrize("mechanism", [CKM_PBE_MD2_DES_CBC, CKM_PBE_MD5_DES_CBC], ids=_name)
def test_key_and_iv_of_pkcs5(p11_module_session: Any, mechanism: int) -> None:
    both, iterations = MD2_KEY_AND_IV, MD2_ITERATIONS
    if mechanism == CKM_PBE_MD5_DES_CBC:
        both, iterations = pbkdf1_md5(PASSWORD, SALT, ITERATIONS), ITERATIONS
    _check_pbe(
        p11_module_session,
        mechanism,
        CKK_DES,
        both[:8],
        both[8:],
        "RFC 8018 section 6.1 (PBES1)",
        iterations,
    )


#: The pseudorandom functions of PBKDF2 whose published vectors are rare.
PBKDF2_CASES: tuple[tuple[int, hashes.HashAlgorithm], ...] = (
    (CKP_PKCS5_PBKD2_HMAC_SHA224, hashes.SHA224()),
    (CKP_PKCS5_PBKD2_HMAC_SHA256, hashes.SHA256()),
    (CKP_PKCS5_PBKD2_HMAC_SHA512_224, hashes.SHA512_224()),
    (CKP_PKCS5_PBKD2_HMAC_SHA512_256, hashes.SHA512_256()),
)


def _pbkdf2_key(rs: Any, prf: int, iterations: int, size: int) -> int:
    if not rs.has_mechanism("PKCS5_PBKD2"):
        pytest.skip("CKM_PKCS5_PBKD2 not supported")
    parameter = mech_pbkdf2(
        CKM_PKCS5_PBKD2, salt=SALT, iterations=iterations, prf=prf, password=PASSWORD
    )
    attrs = {
        CKA_CLASS: CKO_SECRET_KEY,
        CKA_KEY_TYPE: CKK_GENERIC_SECRET,
        CKA_VALUE_LEN: size,
        CKA_TOKEN: False,
        CKA_SENSITIVE: False,
        CKA_EXTRACTABLE: True,
    }
    return gen_secret_key(rs.raw, rs.sh, parameter, attrs)


@pytest.mark.parametrize(
    ("prf", "hash_alg"), PBKDF2_CASES, ids=[_name(prf) for prf, _ in PBKDF2_CASES]
)
def test_pbkdf2(p11_module_session: Any, prf: int, hash_alg: hashes.HashAlgorithm) -> None:
    """The key is longer than each of the hashes, so it needs a second block."""
    rs = p11_module_session
    size = 72
    with without_an_answer(f"CKM_PKCS5_PBKD2 with {prf}", choice=pbkdf2_choice(prf)):
        handle = _pbkdf2_key(rs, prf, ITERATIONS, size)
    try:
        check_key_value(
            rs,
            handle,
            PBKDF2HMAC(hash_alg, size, SALT, ITERATIONS).derive(PASSWORD),
            mechanism="CKM_PKCS5_PBKD2",
            source="PBKDF2 of `cryptography`",
            vector_id=str(prf),
            operation="C_GenerateKey",
        )
    finally:
        destroy_quietly(rs.raw, rs.sh, handle)


def test_pbkdf2_without_an_iteration(p11_module_session: Any) -> None:
    """RFC 8018, section 5.2: the iteration count is "a positive integer". Zero makes no key."""
    rs = p11_module_session
    prf = CKP_PKCS5_PBKD2_HMAC_SHA256
    with without_an_answer("CKM_PKCS5_PBKD2"):
        destroy_quietly(rs.raw, rs.sh, _pbkdf2_key(rs, prf, ITERATIONS, 32))
    refusal = None
    try:
        destroy_quietly(rs.raw, rs.sh, _pbkdf2_key(rs, prf, 0, 32))
    except CkrAssertionError as exc:
        refusal = exc
    reject_or_classify(
        refusal,
        (CKR_MECHANISM_PARAM_INVALID,),
        label="CKM_PKCS5_PBKD2 with zero iterations",
        operation="C_GenerateKey",
        mechanism="CKM_PKCS5_PBKD2",
    )
