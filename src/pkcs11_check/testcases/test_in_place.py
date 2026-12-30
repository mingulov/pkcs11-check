"""Input and output in the same place.

PKCS#11 says of ``C_Encrypt``, ``C_EncryptUpdate``, ``C_Decrypt``, ``C_DecryptUpdate`` and
``C_Digest`` that the two "can be in the same place" (v3.2 sections 5.8, 5.10 and 5.12), and of a
signature with ``CKM_RSA_PKCS`` that they "may begin at the same location in memory" (section
6.1.6). Many programs save a buffer in this way. A module that writes output before it has read
all of the input then returns wrong bytes with ``CKR_OK``.

Each request is made with two buffers first, and only a difference between the two answers is
judged. Whether the first answer is right is the question of the tests with known answers.
"""

from __future__ import annotations

from collections.abc import Iterator, Sequence
from contextlib import contextmanager
from ctypes import byref
from typing import Any, NamedTuple

import pytest

from pkcs11_check.classification import fail_as, xfail_as
from pkcs11_check.raw import types_std
from pkcs11_check.raw.pack import (
    PackedMechanism,
    mech_bytes,
    mech_ctr,
    mech_gcm,
    mech_simple,
)
from pkcs11_check.raw.recipes import destroy_quietly, output_bytes, to_ubyte_buf
from pkcs11_check.raw.rv import ckr_name, expect_rv
from pkcs11_check.raw.types_std import (
    CK_ULONG,
    CKF_DECRYPT,
    CKF_DIGEST,
    CKF_ENCRYPT,
    CKF_SIGN,
    CKM_AES_CBC,
    CKM_AES_CBC_PAD,
    CKM_AES_CTR,
    CKM_AES_ECB,
    CKM_AES_GCM,
    CKM_RSA_PKCS,
    CKR_OK,
)
from pkcs11_check.testcases._genuine_data import fail_if_code_calls_invalid
from pkcs11_check.testcases._key_pairs import KeyUse
from pkcs11_check.testcases._mechanism_requirements import (
    skip_unless_mechanism,
    skip_unless_mechanism_flag,
)
from pkcs11_check.testcases._usable_sizes import rsa_len
from pkcs11_check.testcases.conftest import gen_aes_key_or_xfail, gen_rsa_keypair_or_xfail

pytestmark = pytest.mark.key_is_a_means

_IV = bytes(range(1, 17))
#: 65 blocks, so also a module that works in pieces of 64 or 1024 bytes has more than one.
_DATA = bytes((7 * each + each // 251) % 256 for each in range(1040))
#: What an output can be longer than its input: a padding or a tag, or a block of the part before.
_MORE = 16

_AES: dict[str, PackedMechanism] = {
    "AES_ECB": mech_simple(CKM_AES_ECB),
    "AES_CBC": mech_bytes(CKM_AES_CBC, _IV),
    "AES_CBC_PAD": mech_bytes(CKM_AES_CBC_PAD, _IV),
    "AES_CTR": mech_ctr(CKM_AES_CTR, 128, _IV),
    "AES_GCM": mech_gcm(CKM_AES_GCM, _IV[:12]),
}
#: GCM is left out: a module may keep the text until it has the tag.
_IN_PARTS = ("AES_ECB", "AES_CBC", "AES_CBC_PAD", "AES_CTR")


class _Answer(NamedTuple):
    """The code of the last call, and the output of all calls that returned CKR_OK."""

    function: str
    rv: int
    output: bytes


def _call(rs: Any, function: str, *args: Any) -> None:
    expect_rv(getattr(rs.raw, function)(rs.sh, *args), CKR_OK, context=function, operation=function)


def _run(rs: Any, function: str, data: bytes, room: int, *, same: bool) -> _Answer:
    """One call of ``function`` after its Init, with space for ``room`` bytes of output."""
    source = to_ubyte_buf(data.ljust(room, b"\0") if same else data)
    target = source if same else to_ubyte_buf(bytes(room))
    length = CK_ULONG(room)
    rv = int(getattr(rs.raw, function)(rs.sh, source, len(data), target, byref(length)))
    made = output_bytes(function, target, length.value) if rv == CKR_OK else b""
    return _Answer(function, rv, made)


def _run_in_parts(rs: Any, function: str, parts: Sequence[bytes], *, same: bool) -> _Answer:
    """The same in parts. Each part has a buffer of its own, and the last output shares none.

    A module may keep any number of parts back, so each buffer has room for all input so far.
    """
    output, given = b"", 0
    for part in parts:
        given += len(part)
        step = _run(rs, f"{function}Update", part, given + _MORE, same=same)
        output += step.output
        if step.rv != CKR_OK:
            return step._replace(output=output)
    room = sum(map(len, parts)) + 2 * _MORE  # a module may return all of its output only here
    name, target, length = f"{function}Final", to_ubyte_buf(bytes(room)), CK_ULONG(room)
    rv = int(getattr(rs.raw, name)(rs.sh, target, byref(length)))
    if rv == CKR_OK:
        output += output_bytes(name, target, length.value)
    return _Answer(name, rv, output)


def _judge(function: str, mechanism: str, separate: _Answer, shared: _Answer) -> None:
    """``separate`` is the answer with two buffers, ``shared`` the one with one for both."""
    request = f"{function} with CKM_{mechanism}, input and output in the same place"
    mechanism = f"CKM_{mechanism}"
    refused = shared.rv != CKR_OK
    then = f". {shared.function} then returned {ckr_name(shared.rv)}" if refused else ""
    wanted, got = separate.output, shared.output
    if got != (wanted[: len(got)] if refused else wanted):
        pairs = enumerate(zip(wanted, got, strict=False))
        first = next((at for at, (a, b) in pairs if a != b), min(len(wanted), len(got)))
        fail_as(
            "wrong_result",
            kind="crypto",
            label=request,
            operation=function,
            mechanism=mechanism,
            summary=f"{request}: CKR_OK and wrong output from byte {first} on. The same request "
            f"with two buffers gave the right one{then}",
        )
    if refused:
        fail_if_code_calls_invalid(shared.rv, shared.function, label=request, mechanism=mechanism)
        xfail_as(
            "honest_deviation",
            label=request,
            operation=shared.function,
            mechanism=mechanism,
            expected=CKR_OK,
            actual=shared.rv,
            summary=f"{request}: {shared.function} refused it with {ckr_name(shared.rv)}. "
            "PKCS#11 allows it, and the same request with two buffers worked",
        )


@contextmanager
def _aes_key(rs: Any, mechanism: str, *flags: int) -> Iterator[int]:
    skip_unless_mechanism(rs, mechanism)
    for flag in flags:
        skip_unless_mechanism_flag(rs, mechanism, flag)
    key = gen_aes_key_or_xfail(rs, 256, purpose="a call with one buffer")
    try:
        yield key
    finally:
        destroy_quietly(rs.raw, rs.sh, key)


def _start(rs: Any, function: str, mechanism: str, key: int) -> None:
    _call(rs, f"{function}Init", _AES[mechanism].byref(), key)


def _ciphertext(rs: Any, mechanism: str, key: int) -> bytes:
    _start(rs, "C_Encrypt", mechanism, key)
    made = _run(rs, "C_Encrypt", _DATA, len(_DATA) + _MORE, same=False)
    expect_rv(made.rv, CKR_OK, context="C_Encrypt", operation="C_Encrypt")
    return made.output


def _one_call(rs: Any, function: str, mechanism: str, key: int, data: bytes) -> None:
    answers = []
    for same in (False, True):
        _start(rs, function, mechanism, key)
        answers.append(_run(rs, function, data, len(data) + _MORE, same=same))
        expect_rv(answers[0].rv, CKR_OK, context=function, operation=function)
    _judge(function, mechanism, *answers)


def _in_parts(rs: Any, function: str, mechanism: str, key: int, data: bytes) -> None:
    parts, answers = [data[:512], data[512:528], data[528:]], []
    for same in (False, True):
        _start(rs, function, mechanism, key)
        answers.append(_run_in_parts(rs, function, parts, same=same))
        name = answers[0].function
        expect_rv(answers[0].rv, CKR_OK, context=name, operation=name)
    _judge(f"{function}Update", mechanism, *answers)


@pytest.mark.parametrize("mechanism", _AES)
def test_encrypt_in_place(p11_raw_session: Any, mechanism: str) -> None:
    with _aes_key(p11_raw_session, mechanism, CKF_ENCRYPT) as key:
        _one_call(p11_raw_session, "C_Encrypt", mechanism, key, _DATA)


@pytest.mark.parametrize("mechanism", _AES)
def test_decrypt_in_place(p11_raw_session: Any, mechanism: str) -> None:
    rs = p11_raw_session
    with _aes_key(rs, mechanism, CKF_ENCRYPT, CKF_DECRYPT) as key:
        _one_call(rs, "C_Decrypt", mechanism, key, _ciphertext(rs, mechanism, key))


@pytest.mark.parametrize("mechanism", _IN_PARTS)
def test_encrypt_in_place_in_parts(p11_raw_session: Any, mechanism: str) -> None:
    with _aes_key(p11_raw_session, mechanism, CKF_ENCRYPT) as key:
        _in_parts(p11_raw_session, "C_Encrypt", mechanism, key, _DATA)


@pytest.mark.parametrize("mechanism", _IN_PARTS)
def test_decrypt_in_place_in_parts(p11_raw_session: Any, mechanism: str) -> None:
    rs = p11_raw_session
    with _aes_key(rs, mechanism, CKF_ENCRYPT, CKF_DECRYPT) as key:
        _in_parts(rs, "C_Decrypt", mechanism, key, _ciphertext(rs, mechanism, key))


@pytest.mark.parametrize("mechanism", ["SHA_1", "SHA256", "SHA384", "SHA512", "SHA3_256"])
def test_digest_in_place(p11_raw_session: Any, mechanism: str) -> None:
    rs = p11_raw_session
    skip_unless_mechanism(rs, mechanism)
    skip_unless_mechanism_flag(rs, mechanism, CKF_DIGEST)
    mech, answers = mech_simple(getattr(types_std, f"CKM_{mechanism}")), []
    for same in (False, True):
        _call(rs, "C_DigestInit", mech.byref())
        answers.append(_run(rs, "C_Digest", _DATA, len(_DATA), same=same))
        expect_rv(answers[0].rv, CKR_OK, context="C_Digest", operation="C_Digest")
    _judge("C_Digest", mechanism, *answers)


def test_rsa_sign_in_place(p11_raw_session: Any) -> None:
    """The padding of PKCS #1 v1.5 has no random bytes, so both signatures are the same."""
    rs = p11_raw_session
    skip_unless_mechanism(rs, "RSA_PKCS")
    skip_unless_mechanism_flag(rs, "RSA_PKCS", CKF_SIGN)
    public, private = gen_rsa_keypair_or_xfail(rs, 2048, KeyUse.SIGN)
    try:
        mech, answers = mech_simple(CKM_RSA_PKCS), []
        for same in (False, True):
            _call(rs, "C_SignInit", mech.byref(), private)
            answers.append(_run(rs, "C_Sign", _DATA[:51], rsa_len(private), same=same))
            expect_rv(answers[0].rv, CKR_OK, context="C_Sign", operation="C_Sign")
        _judge("C_Sign", "RSA_PKCS", *answers)
    finally:
        destroy_quietly(rs.raw, rs.sh, public)
        destroy_quietly(rs.raw, rs.sh, private)
