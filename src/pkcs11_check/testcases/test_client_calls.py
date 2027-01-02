"""Calls that widely used clients make, and that a module may still answer in its own way.

Each test names its client. Where the standard allows an answer with which the client cannot
go on, the test records a compatibility note and passes. Wrong output, a lost operation and a
code that the standard does not know stay failures, whoever the client is.

- OpenSSL with pkcs11-provider: the final call of a cipher has room for one block.
- NSS: CKA_VALUE_LEN in the template of the TLS 1.2 key derivation.
- p11-kit: how its iterator gets to a token.

One more call, the start of an AEAD without its parameter by NSS, is tested where the
parameters of the message functions are: test_mech_message.py.
"""

from __future__ import annotations

import ctypes
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from ctypes import byref
from typing import Any

import pytest
from cryptography.hazmat.primitives.ciphers import Cipher
from cryptography.hazmat.primitives.ciphers.algorithms import AES
from cryptography.hazmat.primitives.ciphers.modes import CBC, CTR, ECB

from pkcs11_check.classification import fail_as, xfail_as
from pkcs11_check.compliance import ComplianceLevel, note
from pkcs11_check.fixtures import RawSession
from pkcs11_check.raw.pack import KeyMatMechanism, PackedMechanism, mech_simple
from pkcs11_check.raw.pack_mechanisms import mech_tls12_key_mat
from pkcs11_check.raw.recipes import (
    _cancel_operation,
    destroy_quietly,
    output_bytes,
    request_session_reopen,
    to_ubyte_buf,
    told_attribute,
)
from pkcs11_check.raw.rv import (
    CkrAssertionError,
    ckr_name,
    expect_rv,
    is_undefined_ckr,
    refusal_name,
)
from pkcs11_check.raw.types_std import (
    CK_INFO,
    CK_SLOT_ID,
    CK_SLOT_INFO,
    CK_TOKEN_INFO,
    CK_ULONG,
    CK_UNAVAILABLE_INFORMATION,
    CKA_CLASS,
    CKA_DECRYPT,
    CKA_DERIVE,
    CKA_ENCRYPT,
    CKA_KEY_TYPE,
    CKA_TOKEN,
    CKA_VALUE,
    CKA_VALUE_LEN,
    CKF_DECRYPT,
    CKF_ENCRYPT,
    CKK_AES,
    CKK_AES_XTS,
    CKK_DES,
    CKK_GENERIC_SECRET,
    CKK_SKIPJACK,
    CKM,
    CKM_AES_CBC,
    CKM_AES_CBC_PAD,
    CKM_AES_CFB1,
    CKM_AES_CFB8,
    CKM_AES_CFB64,
    CKM_AES_CFB128,
    CKM_AES_CTR,
    CKM_AES_CTS,
    CKM_AES_ECB,
    CKM_AES_OFB,
    CKM_SHA256,
    CKM_TLS12_KEY_AND_MAC_DERIVE,
    CKO_SECRET_KEY,
    CKR_BUFFER_TOO_SMALL,
    CKR_OK,
)
from pkcs11_check.testcases._block_cipher import BlockCipher, block_cipher_or_skip
from pkcs11_check.testcases._capability_claims import claim_refusal_passes
from pkcs11_check.testcases._derive_requests import derive_key_material_to_params
from pkcs11_check.testcases._generated_iv import key_with_value
from pkcs11_check.testcases._generated_key import secret_key_with_known_value
from pkcs11_check.testcases.conftest import (
    assert_correct,
    destroy_returned_handles,
    import_secret_key_negotiated,
    is_refusal_without_a_reason,
)
from pkcs11_check.testcases.mechanism_catalog import MechEntry
from pkcs11_check.testcases.mechanism_helpers import generate_key_for_encrypt, make_mech_param
from pkcs11_check.testcases.test_tls12 import (
    _CLIENT_RANDOM,
    _PRE_MASTER_SECRET,
    _SERVER_RANDOM,
    _tls12_prf_sha256,
)

pytestmark = pytest.mark.interop

_LENGTHS: tuple[int, ...] = (16, 17, 32, 100)
_UNTOUCHED = 0xA5
#: No cipher holds back more than this. A larger size is no answer to a buffer that is too small.
_MOST_HELD_BACK = 4096


def _feedback(segment: int) -> Callable[[bytes, bytes, bytes], bytes]:
    """CFB with ``segment`` bytes, or OFB for 0."""

    def encrypt(key: bytes, iv: bytes, data: bytes) -> bytes:
        cipher, register, out = Cipher(AES(key), ECB()).encryptor(), iv, b""
        for start in range(0, len(data), segment or 16):
            part = data[start : start + (segment or 16)]
            stream = cipher.update(register)
            made = bytes(a ^ b for a, b in zip(part, stream, strict=False))
            register = (register + made)[-16:] if segment else stream
            out += made
        return out

    return encrypt


def _cbc(key: bytes, iv: bytes, data: bytes) -> bytes:
    return Cipher(AES(key), CBC(iv)).encryptor().update(data)


def _cbc_pad(key: bytes, iv: bytes, data: bytes) -> bytes:
    room = 16 - len(data) % 16
    return _cbc(key, iv, data + bytes([room]) * room)


#: What the host calculates itself. The other modes are checked with a round trip only.
_REFERENCES: dict[int, Callable[[bytes, bytes, bytes], bytes]] = {
    int(CKM_AES_ECB): lambda key, _iv, data: Cipher(AES(key), ECB()).encryptor().update(data),
    int(CKM_AES_CBC): _cbc,
    int(CKM_AES_CBC_PAD): _cbc_pad,
    int(CKM_AES_CTR): lambda key, iv, data: Cipher(AES(key), CTR(iv)).encryptor().update(data),
    int(CKM_AES_OFB): _feedback(0),
    int(CKM_AES_CFB8): _feedback(1),
    int(CKM_AES_CFB64): _feedback(8),
    int(CKM_AES_CFB128): _feedback(16),
}


def _parameter_iv(packed: PackedMechanism | None) -> bytes:
    """The IV or counter block: all of the parameter, or the end of CK_AES_CTR_PARAMS."""
    if packed is None:
        return b""
    return ctypes.string_at(packed.ck.pParameter, packed.ck.ulParameterLen)[-16:]


@contextmanager
def _cancelled_on_failure(rs: RawSession, flag: int) -> Iterator[None]:
    """Leave no operation behind: the next test uses the same session, or a new one if asked."""
    try:
        yield
    except BaseException:
        _cancel_operation(rs.raw, rs.sh, flag)
        request_session_reopen()
        raise


def _final(rs: RawSession, function: str, room: int) -> tuple[int, int, bytes]:
    """The final call with ``room`` bytes: its code, the length it set, and the output."""
    out = (ctypes.c_ubyte * (room + 64))(*([_UNTOUCHED] * (room + 64)))
    length = CK_ULONG(room)
    rv = int(getattr(rs.raw, function)(rs.sh, out, byref(length)))
    if any(byte != _UNTOUCHED for byte in out[room:]) or (rv == CKR_OK and length.value > room):
        fail_as(
            "wrong_result",
            label=f"{function} writes more than the buffer holds",
            operation=function,
            actual=rv,
            summary=f"{function} got a buffer of {room} bytes and wrote or reported more "
            f"(length {length.value}, {ckr_name(rv)})",
        )
    return rv, length.value, bytes(out[: length.value]) if rv == CKR_OK else b""


def _with_one_block_at_the_end(
    rs: RawSession, *, decrypt: bool, key: int, mech: PackedMechanism, data: bytes, block: int
) -> tuple[bytes, bool]:
    """Init, one Update and the final call with one block. Whether that was too small."""
    direction = "Decrypt" if decrypt else "Encrypt"
    init, update, final = (f"C_{direction}{step}" for step in ("Init", "Update", "Final"))
    expect_rv(getattr(rs.raw, init)(rs.sh, mech.byref(), key), CKR_OK, operation=init)
    with _cancelled_on_failure(rs, int(CKF_DECRYPT if decrypt else CKF_ENCRYPT)):
        out = (ctypes.c_ubyte * (len(data) + 256))()
        length = CK_ULONG(len(out))
        rv = getattr(rs.raw, update)(rs.sh, to_ubyte_buf(data), len(data), out, byref(length))
        expect_rv(rv, CKR_OK, operation=update)
        start = output_bytes(update, out, length.value)
        rv, needed, end = _final(rs, final, block)
        if rv != CKR_BUFFER_TOO_SMALL:
            expect_rv(rv, CKR_OK, operation=final)
            return start + end, False
        if not block < needed <= _MOST_HELD_BACK:
            fail_as(
                "self_contradiction",
                label=f"{final}: size after CKR_BUFFER_TOO_SMALL",
                operation=final,
                actual=rv,
                summary=f"{final} refused a buffer of {block} bytes with CKR_BUFFER_TOO_SMALL "
                f"and asks for {needed}",
            )
        rv, _length, end = _final(rs, final, needed)
        if rv != CKR_OK:
            fail_as(
                "self_contradiction",
                label=f"{final}: call with the size it asked for",
                operation=final,
                expected=CKR_OK,
                actual=rv,
                summary=f"{final} asked for {needed} bytes with CKR_BUFFER_TOO_SMALL, which keeps "
                f"the operation, and then refused them with {refusal_name(rv)}: output is lost",
            )
        return start + end, True


#: The ciphers in parts that pkcs11-provider offers to OpenSSL (src/cipher.c of 1.3.0). For
#: another mechanism the note must not say that this client fails.
_PKCS11_PROVIDER_CIPHERS = frozenset(
    map(
        int,
        (
            CKM_AES_ECB,
            CKM_AES_CBC,
            CKM_AES_CBC_PAD,
            CKM_AES_OFB,
            CKM_AES_CFB128,
            CKM_AES_CFB1,
            CKM_AES_CFB8,
            CKM_AES_CTR,
            CKM_AES_CTS,
        ),
    )
)


def test_final_call_with_room_for_one_block(
    p11_module_session: RawSession, mech_multipart_encrypt_entry: MechEntry
) -> None:
    """OpenSSL, through pkcs11-provider: C_EncryptFinal and C_DecryptFinal get one block.

    PKCS#11 v3.2 section 5.2 says that a function should return as much output as it can, so a
    module may hold more back and answer CKR_BUFFER_TOO_SMALL. The client then fails. The
    operation stays, and with the needed size the output must be complete.
    """
    rs, entry = p11_module_session, mech_multipart_encrypt_entry
    config, name = entry.config, entry.mech_name
    assert config is not None and config.key_type is not None
    if config.auth_tag_included or config.is_keypair:
        pytest.skip(f"{name}: no block or stream mode")
    if config.key_type == CKK_AES_XTS:
        pytest.skip(f"{name}: the standard defines the lengths only for one call")
    mech_param = make_mech_param(entry)
    if mech_param == "SKIP":
        pytest.skip(f"{name}: cannot build mech param generically")
    mech = mech_param if mech_param is not None else mech_simple(CKM(entry.mech_id))
    # A stream mode has the block of its cipher.
    block = config.block_size or (8 if config.key_type in (CKK_DES, CKK_SKIPJACK) else 16)
    lengths = _LENGTHS
    if config.input_constraint == "block_aligned":
        lengths = tuple(dict.fromkeys(length // block * block for length in _LENGTHS))

    reference = _REFERENCES.get(entry.mech_id)
    value: bytes | None = None
    if reference is not None:
        attrs = {CKA_TOKEN: False, CKA_ENCRYPT: True, CKA_DECRYPT: True}
        key, value = key_with_value(
            rs,
            CKK_AES,
            attrs,
            f"{name} key",
            lambda: generate_key_for_encrypt(rs, entry, config)[0],
        )
    else:
        key, _ = generate_key_for_encrypt(rs, entry, config)

    too_small: dict[str, list[int]] = {}
    try:
        for length in lengths:
            data = expected = bytes(range(length))
            for decrypt in (False, True):
                direction = "decryption" if decrypt else "encryption"
                final = "C_DecryptFinal" if decrypt else "C_EncryptFinal"
                try:
                    data, small = _with_one_block_at_the_end(
                        rs, decrypt=decrypt, key=key, mech=mech, data=data, block=block
                    )
                except CkrAssertionError as exc:
                    if claim_refusal_passes(exc, rs, probe_key=f"{name}: {direction} in parts"):
                        return
                    raise
                if small:
                    too_small.setdefault(final, []).append(length)
                label = f"{name}: {length} bytes in parts with one block for {final}"
                if decrypt:
                    assert_correct(actual=data, expected=expected, label=label, operation=final)
                elif reference is not None and value is not None:
                    right = reference(value, _parameter_iv(mech_param), expected)
                    assert_correct(actual=data, expected=right, label=label, operation=final)
    finally:
        destroy_quietly(rs.raw, rs.sh, key)
        if too_small:
            calls = "; ".join(f"{final} with {held} bytes" for final, held in too_small.items())
            client = (
                "OpenSSL with pkcs11-provider"
                if int(entry.mech_id) in _PKCS11_PROVIDER_CIPHERS
                else "a client with room for one block only"
            )
            note(
                f"Client compatibility, {client}: {name} holds back more than one block "
                f"({block} bytes) for the final call ({calls}) and answers CKR_BUFFER_TOO_SMALL. "
                "A client that has room for one block only and does not try again fails there. "
                "The standard allows the answer.",
                ComplianceLevel.EXTENDED,
                reference="PKCS#11 v3.2 section 5.2",
            )


_TLS_NAME = "CKM_TLS12_KEY_AND_MAC_DERIVE"
_WRITE_KEY_LEN = 16
_BLOCK = bytes(range(0x30, 0x40))


def _key_block(master_secret: bytes) -> tuple[bytes, ...]:
    """The two write keys and the two IVs, without MAC keys (RFC 5246 section 6.3)."""
    made = _tls12_prf_sha256(master_secret, b"key expansion", _SERVER_RANDOM, _CLIENT_RANDOM, 64)
    return tuple(made[start : start + 16] for start in range(0, 64, 16))


def _check_write_key(
    rs: RawSession, cipher: BlockCipher | None, key: int, expected: bytes, label: str
) -> None:
    """Compare by use, which a token with only sensitive keys allows too, or by value."""
    actual: Any
    if cipher is not None:
        actual = cipher.encrypt(rs, key, _BLOCK)
        expected = _cbc(expected, bytes(16), _BLOCK)
    else:
        actual = told_attribute(rs.raw, rs.sh, key, CKA_VALUE)
        if actual is None:
            pytest.skip(f"{label}: the token can neither use an AES key nor show it")
    assert_correct(actual=actual, expected=expected, label=label, operation="C_DeriveKey")


def _derive(rs: RawSession, master: int, extra: dict[Any, Any]) -> KeyMatMechanism:
    mech = mech_tls12_key_mat(
        CKM_TLS12_KEY_AND_MAC_DERIVE,
        _CLIENT_RANDOM,
        _SERVER_RANDOM,
        hash_mech=CKM_SHA256,
        key_size_bits=_WRITE_KEY_LEN * 8,
    )
    template = {
        CKA_CLASS: CKO_SECRET_KEY,
        CKA_KEY_TYPE: CKK_AES,
        CKA_ENCRYPT: True,
        CKA_DECRYPT: True,
        CKA_TOKEN: False,
        **extra,
    }
    derive_key_material_to_params(rs, master, template, mech)
    return mech


def _check_and_destroy(
    rs: RawSession,
    mech: KeyMatMechanism,
    cipher: BlockCipher | None,
    right: tuple[bytes, ...],
    label: str,
) -> None:
    out = mech.key_mat_out
    client_key, server_key, client_iv, server_iv = right
    try:
        _check_write_key(rs, cipher, int(out.hClientKey), client_key, f"{label}: client key")
        _check_write_key(rs, cipher, int(out.hServerKey), server_key, f"{label}: server key")
        for name, iv in (("iv_client", client_iv), ("iv_server", server_iv)):
            assert_correct(
                actual=mech.buffer_bytes(name),
                expected=iv,
                label=f"{label}: {name}",
                operation="C_DeriveKey",
            )
    finally:
        destroy_returned_handles(
            rs, out.hClientMacSecret, out.hServerMacSecret, out.hClientKey, out.hServerKey
        )


def test_tls12_key_derivation_with_the_key_length(p11_raw_session: RawSession) -> None:
    """NSS: CKA_VALUE_LEN with the length that ulKeySizeInBits already gives.

    PKCS#11 v3.2 section 6.40.6 lets the template describe the write keys and forbids only
    other values for CKA_SENSITIVE, CKA_ALWAYS_SENSITIVE, CKA_EXTRACTABLE and
    CKA_NEVER_EXTRACTABLE. So nothing there excludes this attribute, and it agrees with the
    parameter. But section 4.1.1 lets a token be more restrictive and refuse a template that
    names what the function itself supplies. A clean refusal is therefore a deviation from
    what the mechanism describes (xfail), and no violation.
    """
    rs = p11_raw_session
    if not rs.has_mechanism("TLS12_KEY_AND_MAC_DERIVE"):
        pytest.skip(f"{_TLS_NAME} not supported")
    aes = rs.has_mechanism_flag("AES_ECB", int(CKF_ENCRYPT)) or rs.has_mechanism_flag(
        "AES_CBC", int(CKF_ENCRYPT)
    )
    cipher = block_cipher_or_skip(rs, int(CKF_ENCRYPT)) if aes else None
    attrs = {CKA_DERIVE: True, CKA_TOKEN: False}
    master, secret = secret_key_with_known_value(
        rs,
        lambda: import_secret_key_negotiated(
            rs, CKK_GENERIC_SECRET, _PRE_MASTER_SECRET, attrs=attrs, purpose="TLS master secret"
        ),
        key_type=CKK_GENERIC_SECRET,
        value=_PRE_MASTER_SECRET,
        attrs=attrs,
    )
    right = _key_block(secret)
    try:
        try:
            mech = _derive(rs, master, {})
        except CkrAssertionError as exc:
            if claim_refusal_passes(exc, rs, probe_key=_TLS_NAME):
                return
            raise
        _check_and_destroy(rs, mech, cipher, right, f"{_TLS_NAME} without CKA_VALUE_LEN")
        label = f"{_TLS_NAME} with the matching CKA_VALUE_LEN"
        try:
            mech = _derive(rs, master, {CKA_VALUE_LEN: _WRITE_KEY_LEN})
        except CkrAssertionError as exc:
            if is_refusal_without_a_reason(exc.rv):
                raise
            xfail_as(
                "honest_deviation",
                kind="metadata",
                label=label,
                operation="C_DeriveKey",
                mechanism=_TLS_NAME,
                expected=CKR_OK,
                actual=exc.rv,
                spec_ref="PKCS#11 v3.2 section 6.40.6",
                summary=f"Client compatibility, NSS: {label} is refused with "
                f"{refusal_name(exc.rv)}, and works without the attribute. NSS always adds it, so "
                "TLS 1.2 with RSA key exchange fails with keys in this token",
            )
        _check_and_destroy(rs, mech, cipher, right, label)
    finally:
        destroy_quietly(rs.raw, rs.sh, master)


#: More slots than this are no believable answer, and no array is made for them.
_MOST_SLOTS = 100_000


def _where_the_iterator_stops(raw: Any, target: int) -> str | None:
    """Make the calls of the iterator until it has the token in the slot ``target``.

    None if it gets there, or the call at which it does not and what that answered.
    """

    def ask(function: str, *args: Any) -> int:
        rv = int(getattr(raw, function)(*args))
        if is_undefined_ckr(rv):
            fail_as(
                "self_contradiction",
                kind="metadata",
                label=f"{function} of a token iterator",
                operation=function,
                inherit_mechanism=False,
                expected=CKR_OK,
                actual=rv,
                summary=f"{function} returned the undefined CK_RV {ckr_name(rv)}",
            )
        return rv

    info = CK_INFO()
    rv = ask("C_GetInfo", byref(info))
    if rv != CKR_OK:
        return f"C_GetInfo returned {ckr_name(rv)}, so the client skips the module"

    unknown = int(CK_UNAVAILABLE_INFORMATION)
    count = CK_ULONG(unknown)
    rv = ask("C_GetSlotList", 1, None, byref(count))
    if rv != CKR_OK:
        return f"C_GetSlotList for the count returned {ckr_name(rv)}, so the client gives up"
    capacity = count.value
    if capacity > _MOST_SLOTS:
        told = "no count" if capacity == unknown else f"the count {capacity}"
        return f"C_GetSlotList returned CKR_OK and {told}, so it is not known what the client gets"

    # No byte of this value is one of the target, so an entry that the module did not write
    # never looks like the target.
    unwritten = unknown ^ target
    slots = (CK_SLOT_ID * (capacity + 1))(*[unwritten] * (capacity + 1))
    rv = ask("C_GetSlotList", 1, slots, byref(count))
    found = f"with room for {capacity} slots returned {ckr_name(rv)} and the count {count.value}"
    if rv != CKR_OK:
        return f"C_GetSlotList {found}, so the client gives up"
    listed = list(slots[: min(count.value, capacity)])
    if target not in listed:
        if count.value > capacity or unwritten in listed:
            return f"C_GetSlotList {found}, but not all entries, so the slot may be missing there"
        return f"C_GetSlotList {found}, and the slot is not among them"

    for function, answer in (
        ("C_GetSlotInfo", CK_SLOT_INFO()),
        ("C_GetTokenInfo", CK_TOKEN_INFO()),
    ):
        rv = ask(function, target, byref(answer))
        if rv != CKR_OK:
            return f"{function} returned {ckr_name(rv)}, so the client skips the slot"
    return None


def test_token_iterator_reaches_the_token(p11_module_session: RawSession) -> None:
    """p11-kit: its iterator for tokens, limited to the slot of this run.

    p11_kit_iter_next asks each of these calls once and does not try again, also if the number
    of slots changes between the two calls of C_GetSlotList, which the standard expects. So a
    lookup that ends early is a note about this client and no failure, unless the module gives a
    code that the standard does not know. It passes without a note
    if the client gets the token. A session, a login or an object is not part of this.
    """
    rs = p11_module_session
    stopped = _where_the_iterator_stops(rs.raw, int(rs.slot_id))
    if stopped is not None:
        note(
            f"Client compatibility, p11-kit: its token iterator does not reach the token in slot "
            f"{int(rs.slot_id)}: {stopped}.",
            ComplianceLevel.EXTENDED,
            reference="PKCS#11 v3.2 section 5.5.1",
        )
