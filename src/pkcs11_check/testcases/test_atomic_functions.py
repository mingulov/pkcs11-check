"""The atomic functions of the draft of PKCS #11 3.3: start and operation in one call.

Each result is compared with other software. Beside that there is one rule of their own: such a
call leaves no operation behind, whatever it answers, and it does not touch a running one.

``C_VerifyRecoverAtomic`` has no test: in the draft it has no output for the recovered data.
"""

from __future__ import annotations

import hashlib
import hmac
from collections.abc import Iterator
from contextlib import contextmanager, suppress
from ctypes import byref
from typing import Any

import pytest
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric import padding
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.hashes import SHA256

from pkcs11_check import classification as C  # noqa: N812
from pkcs11_check.compliance import ComplianceLevel, note
from pkcs11_check.raw.pack import (
    PackedMechanism,
    attr_bytes,
    mech_bytes,
    mech_simple,
    template,
)
from pkcs11_check.raw.pack_mechanisms import mech_gcm_message
from pkcs11_check.raw.recipes import (
    destroy_quietly,
    fitting,
    output_bytes,
    output_of,
    to_ubyte_buf,
)
from pkcs11_check.raw.rv import CkrAssertionError, ckr_name, expect_rv
from pkcs11_check.raw.types_std import (
    CK_BYTE,
    CK_OBJECT_HANDLE,
    CK_ULONG,
    CKA_DECRYPT,
    CKA_ENCRYPT,
    CKA_LABEL,
    CKA_SIGN,
    CKA_SIGN_RECOVER,
    CKA_TOKEN,
    CKA_VERIFY,
    CKF,
    CKF_DECRYPT,
    CKF_DIGEST,
    CKF_ENCRYPT,
    CKF_SIGN,
    CKF_SIGN_RECOVER,
    CKF_VERIFY,
    CKK_AES,
    CKK_GENERIC_SECRET,
    CKM,
    CKM_AES_CBC,
    CKM_AES_GCM,
    CKM_RSA_PKCS,
    CKM_SHA256,
    CKM_SHA256_HMAC,
    CKM_SHA256_RSA_PKCS,
    CKR_BUFFER_TOO_SMALL,
    CKR_KEY_FUNCTION_NOT_PERMITTED,
    CKR_OK,
    CKR_OPERATION_ACTIVE,
    CKR_OPERATION_NOT_INITIALIZED,
    CKR_SIGNATURE_INVALID,
)
from pkcs11_check.testcases._draft import require_ok, require_refused
from pkcs11_check.testcases._genuine_data import fail_if_code_calls_invalid
from pkcs11_check.testcases._key_pairs import KeyUse
from pkcs11_check.testcases._object_labels import new_object_label
from pkcs11_check.testcases._rsa_export import read_rsa_public_key_or_xfail
from pkcs11_check.testcases.conftest import (
    CIPHER_OP_RUNTIME_REJECT_RVS,
    assert_correct,
    gen_rsa_keypair_or_xfail,
    import_secret_key_negotiated,
    xfail_if_known_ckr,
)

pytestmark = [pytest.mark.full, pytest.mark.key_is_a_means]

_DATA = b"pkcs11-check: start and operation in one call. "
_AES_KEY, _MAC_KEY = bytes(range(16)), bytes(range(32))
_IV, _NONCE = bytes(range(16)), bytes(range(12))
_AAD = b"data beside the message"
_FROM = "the draft of PKCS#11 3.3"


def _needs(name: str) -> pytest.MarkDecorator:
    return pytest.mark.needs_function(name)


def _mechanism_or_skip(rs: Any, mechanism: CKM, flag: CKF) -> CKM:
    if not rs.has_mechanism_flag(mechanism, flag):
        pytest.skip(f"{mechanism} not supported with {flag}")
    return mechanism


class _Atomic:
    """One function with its mechanism and key. ``ask`` and ``output`` keep to section 5.2."""

    def __init__(
        self, rs: Any, function: str, packed: PackedMechanism, mechanism: CKM, *key: int
    ) -> None:
        self._rs, self.function, self.mechanism = rs, function, mechanism
        self._first = (rs.sh, packed.byref(), *key)

    def call(self, *args: Any) -> int:
        return int(getattr(self._rs.raw, self.function)(*self._first, *args))

    def answer(self, *inputs: bytes | None, room: int = 4096) -> tuple[int, bytes, int]:
        """The code, the bytes in a buffer of *room*, and the length that the module names."""
        out, length = (CK_BYTE * room)(), CK_ULONG(room)
        rv = self.call(*_given(inputs), out, byref(length))
        return rv, output_of(self.function, rv, out, length.value), length.value

    def output(self, *inputs: bytes | None) -> bytes:
        """Ask for the length, then for the output."""
        length = CK_ULONG(0)
        self.ok(self.call(*_given(inputs), None, byref(length)), "the length of the output")
        rv, output, _ = self.answer(*inputs, room=max(1, length.value))
        self.ok(rv, "the output")
        return output

    def ok(self, rv: int, what: str) -> None:
        require_ok(rv, what, operation=self.function, mechanism=self.mechanism)

    def takes(self, rv: int, what: str) -> None:
        """`ok` for genuine data from other software."""
        label = f"{self.mechanism}: {what}"
        fail_if_code_calls_invalid(rv, self.function, label=label, source=_FROM)
        self.ok(rv, what)

    def same(self, actual: bytes, expected: bytes, what: str) -> None:
        assert_correct(
            actual=actual,
            expected=expected,
            label=f"{self.function}, {self.mechanism}: {what}",
            operation=self.function,
            mechanism=str(self.mechanism),
        )

    def refused(self, rv: int, wanted: tuple[Any, ...], what: str) -> None:
        text = f"{self.function}, {what}"
        require_refused(rv, wanted, text, operation=self.function, mechanism=self.mechanism)

    def wrong(self, reason: str, what: str, **fields: Any) -> None:
        label = f"{self.function}, {self.mechanism}"
        C.fail_as(
            reason,
            kind="crypto",
            label=label,
            operation=self.function,
            mechanism=str(self.mechanism),
            source=_FROM,
            summary=f"{label}: {what}",
            **fields,
        )


def _given(inputs: tuple[bytes | None, ...]) -> list[Any]:
    """Each input with its length, and NULL for one that the call does not have.

    Empty data get an address: whether NULL stands for them is a question of its own.
    """
    pairs = ((None, 0) if data is None else (to_ubyte_buf(data), len(data)) for data in inputs)
    return [each for pair in pairs for each in pair]


_ATTRIBUTES = {
    "sign": CKA_SIGN,
    "verify": CKA_VERIFY,
    "encrypt": CKA_ENCRYPT,
    "decrypt": CKA_DECRYPT,
}


@contextmanager
def _secret_key(rs: Any, kind: Any, value: bytes, **uses: bool) -> Iterator[int]:
    """A key with *value* and these uses; the names are those of `_ATTRIBUTES`."""
    attrs = {CKA_TOKEN: False, **{_ATTRIBUTES[name]: given for name, given in uses.items()}}
    key = import_secret_key_negotiated(rs, kind, value, attrs=attrs)
    try:
        yield key
    finally:
        destroy_quietly(rs.raw, rs.sh, key)


@contextmanager
def _rsa_pair(rs: Any, needs: KeyUse | None = None, **attrs: Any) -> Iterator[tuple[Any, int]]:
    """The public key for other software, and the handle of the private one."""
    public, private = gen_rsa_keypair_or_xfail(rs, 2048, needs, **attrs)
    try:
        yield read_rsa_public_key_or_xfail(rs, public), private
    finally:
        destroy_quietly(rs.raw, rs.sh, public)
        destroy_quietly(rs.raw, rs.sh, private)


# -- digest -------------------------------------------------------------------------------


@_needs("C_DigestAtomic")
@pytest.mark.parametrize("size", (0, 1, 1000))
def test_digest(p11_raw_session: Any, size: int) -> None:
    rs = p11_raw_session
    mechanism = _mechanism_or_skip(rs, CKM_SHA256, CKF_DIGEST)
    data = (_DATA * 30)[:size]
    digest = _Atomic(rs, "C_DigestAtomic", mech_simple(mechanism), mechanism)
    digest.same(digest.output(data), hashlib.sha256(data).digest(), f"{size} bytes")


@_needs("C_DigestAtomic")
def test_digest_over_its_input(p11_raw_session: Any) -> None:
    """The draft: "it is OK if pData and pDigest point to the same location"."""
    rs = p11_raw_session
    mechanism = _mechanism_or_skip(rs, CKM_SHA256, CKF_DIGEST)
    digest = _Atomic(rs, "C_DigestAtomic", mech_simple(mechanism), mechanism)
    data = to_ubyte_buf(_DATA)
    length = CK_ULONG(len(_DATA))
    digest.ok(digest.call(data, len(_DATA), data, byref(length)), "output over the input")
    digest.same(
        output_bytes("C_DigestAtomic", data, length.value, room=len(_DATA)),
        hashlib.sha256(_DATA).digest(),
        "output over the input",
    )


# -- signatures and MACs ------------------------------------------------------------------


@_needs("C_SignAtomic")
@pytest.mark.parametrize("size", (0, 1, 1000))
def test_mac(p11_raw_session: Any, size: int) -> None:
    rs = p11_raw_session
    mechanism = _mechanism_or_skip(rs, CKM_SHA256_HMAC, CKF_SIGN)
    data = (_DATA * 30)[:size]
    with _secret_key(rs, CKK_GENERIC_SECRET, _MAC_KEY, sign=True) as key:
        sign = _Atomic(rs, "C_SignAtomic", mech_simple(mechanism), mechanism, key)
        mac = sign.output(data)
    sign.same(mac, hmac.digest(_MAC_KEY, data, "sha256"), f"{size} bytes")


@_needs("C_VerifyAtomic")
def test_check_of_a_mac(p11_raw_session: Any) -> None:
    """The genuine MAC is right, and with one other bit it is wrong."""
    rs = p11_raw_session
    mechanism = _mechanism_or_skip(rs, CKM_SHA256_HMAC, CKF_VERIFY)
    mac = hmac.digest(_MAC_KEY, _DATA, "sha256")
    with _secret_key(rs, CKK_GENERIC_SECRET, _MAC_KEY, verify=True) as key:
        check = _Atomic(rs, "C_VerifyAtomic", mech_simple(mechanism), mechanism, key)
        rv = check.call(*_given((_DATA, mac)))
        check.takes(rv, "a genuine MAC")
        for what, data, given in (
            ("a changed MAC", _DATA, bytes([mac[0] ^ 1]) + mac[1:]),
            ("the MAC of other data", _DATA[1:], mac),
        ):
            rv = check.call(*_given((data, given)))
            if rv == CKR_OK:
                check.wrong("accepted_invalid", f"{what} is accepted", actual=rv)
            check.refused(rv, (CKR_SIGNATURE_INVALID,), what)


@_needs("C_SignAtomic")
def test_signature(p11_raw_session: Any) -> None:
    rs = p11_raw_session
    mechanism = _mechanism_or_skip(rs, CKM_SHA256_RSA_PKCS, CKF_SIGN)
    with _rsa_pair(rs, KeyUse.SIGN) as (public, private):
        sign = _Atomic(rs, "C_SignAtomic", mech_simple(mechanism), mechanism, private)
        signature = sign.output(_DATA)
    try:
        public.verify(signature, _DATA, padding.PKCS1v15(), SHA256())
    except InvalidSignature:
        sign.wrong("wrong_result", "another implementation calls the signature invalid")


@_needs("C_SignRecoverAtomic")
def test_signature_with_its_data(p11_raw_session: Any) -> None:
    rs = p11_raw_session
    mechanism = _mechanism_or_skip(rs, CKM_RSA_PKCS, CKF_SIGN_RECOVER)
    with _rsa_pair(rs, public_attrs={CKA_VERIFY: True}, private_attrs={CKA_SIGN_RECOVER: True}) as (
        public,
        private,
    ):
        sign = _Atomic(rs, "C_SignRecoverAtomic", mech_simple(mechanism), mechanism, private)
        signature = sign.output(_DATA)
    recovered = b""
    with suppress(InvalidSignature):
        recovered = public.recover_data_from_signature(signature, padding.PKCS1v15(), None)
    sign.same(recovered, _DATA, "the data in the signature")


# -- ciphers ------------------------------------------------------------------------------


@_needs("C_EncryptAtomic")
def test_encryption(p11_raw_session: Any) -> None:
    """A cipher without a tag gets no data beside the message: NULL and 0."""
    rs = p11_raw_session
    mechanism = _mechanism_or_skip(rs, CKM_AES_CBC, CKF_ENCRYPT)
    plain = _DATA.ljust(48, b".")
    cipher = Cipher(algorithms.AES(_AES_KEY), modes.CBC(_IV)).encryptor()
    with _secret_key(rs, CKK_AES, _AES_KEY, encrypt=True) as key:
        encrypt = _Atomic(rs, "C_EncryptAtomic", mech_bytes(mechanism, _IV), mechanism, key)
        output = encrypt.output(None, plain)
    encrypt.same(output, cipher.update(plain) + cipher.finalize(), "the ciphertext")


@_needs("C_DecryptAtomic")
def test_decryption(p11_raw_session: Any) -> None:
    rs = p11_raw_session
    mechanism = _mechanism_or_skip(rs, CKM_AES_CBC, CKF_DECRYPT)
    plain = _DATA.ljust(48, b".")
    cipher = Cipher(algorithms.AES(_AES_KEY), modes.CBC(_IV)).encryptor()
    sealed = cipher.update(plain) + cipher.finalize()
    with _secret_key(rs, CKK_AES, _AES_KEY, decrypt=True) as key:
        decrypt = _Atomic(rs, "C_DecryptAtomic", mech_bytes(mechanism, _IV), mechanism, key)
        output = decrypt.output(None, sealed)
    decrypt.same(output, plain, "the plaintext")


@_needs("C_EncryptAtomic")
def test_encryption_with_a_tag(p11_raw_session: Any) -> None:
    """AES-GCM has the parameter of the message functions, so the tag is not in the output."""
    rs = p11_raw_session
    mechanism = _mechanism_or_skip(rs, CKM_AES_GCM, CKF_ENCRYPT)
    expected = AESGCM(_AES_KEY).encrypt(_NONCE, _DATA, _AAD)
    packed = mech_gcm_message(mechanism, _NONCE)
    with _secret_key(rs, CKK_AES, _AES_KEY, encrypt=True) as key:
        encrypt = _Atomic(rs, "C_EncryptAtomic", packed, mechanism, key)
        output = encrypt.output(_AAD, _DATA)
    encrypt.same(output, expected[:-16], "the ciphertext")
    encrypt.same(packed.buffer_bytes("tag"), expected[-16:], "the tag")


@_needs("C_DecryptAtomic")
def test_decryption_with_a_tag(p11_raw_session: Any) -> None:
    """The genuine message opens. With one other bit in any part of it there is no plaintext."""
    rs = p11_raw_session
    mechanism = _mechanism_or_skip(rs, CKM_AES_GCM, CKF_DECRYPT)
    sealed = AESGCM(_AES_KEY).encrypt(_NONCE, _DATA, _AAD)
    text, tag = sealed[:-16], sealed[-16:]
    with _secret_key(rs, CKK_AES, _AES_KEY, decrypt=True) as key:
        for what, beside, given, its_tag in (
            ("", _AAD, text, tag),
            ("a changed tag", _AAD, text, bytes([tag[0] ^ 1]) + tag[1:]),
            ("a changed ciphertext", _AAD, bytes([text[0] ^ 1]) + text[1:], tag),
            ("changed data beside the message", _AAD[1:], text, tag),
        ):
            packed = mech_gcm_message(mechanism, _NONCE)
            packed.buffer_storage("tag")[0][:] = its_tag
            decrypt = _Atomic(rs, "C_DecryptAtomic", packed, mechanism, key)
            rv, plain, _ = decrypt.answer(beside, given)
            if not what:
                decrypt.takes(rv, "a genuine message")
                decrypt.same(plain, _DATA, "the plaintext")
            elif rv == CKR_OK:
                decrypt.wrong("accepted_invalid", f"{what} is accepted", actual=rv)
            else:
                decrypt.refused(rv, (), what)


# -- the call is over when it returns -----------------------------------------------------


@_needs("C_SignAtomic")
@pytest.mark.parametrize("room", (8, 64), ids=("too-small", "enough"))
def test_nothing_is_left_behind(p11_raw_session: Any, room: int) -> None:
    """Neither a success nor a buffer that is too small leaves an operation for C_Sign."""
    rs = p11_raw_session
    mechanism = _mechanism_or_skip(rs, CKM_SHA256_HMAC, CKF_SIGN)
    expected = hmac.digest(_MAC_KEY, _DATA, "sha256")
    with _secret_key(rs, CKK_GENERIC_SECRET, _MAC_KEY, sign=True) as key:
        sign = _Atomic(rs, "C_SignAtomic", mech_simple(mechanism), mechanism, key)
        what = f"a buffer of {room} bytes"
        rv, mac, length = sign.answer(_DATA, room=room)
        if room > len(expected):
            sign.ok(rv, what)
            sign.same(mac, expected, what)
        elif rv == CKR_OK:
            sign.wrong("wrong_result", f"{what} is called enough", actual=rv)
        else:
            sign.refused(rv, (CKR_BUFFER_TOO_SMALL,), what)
            if length < len(expected):
                text = f"{length} bytes are named and {len(expected)} are needed"
                sign.wrong("wrong_result", f"{what}: {text}", actual=rv)
        out, size = (CK_BYTE * 64)(), CK_ULONG(64)
        rv = rs.raw.C_Sign(rs.sh, *_given((_DATA,)), out, byref(size))
    wanted, text = (CKR_OPERATION_NOT_INITIALIZED,), f"C_Sign after C_SignAtomic with {what}"
    require_refused(rv, wanted, text, operation="C_Sign", mechanism=mechanism)


@_needs("C_DigestAtomic")
def test_a_running_digest_goes_on(p11_raw_session: Any) -> None:
    """The call is refused, or it works. A digest that still runs then stays right.

    The draft does not say that it goes on, so its end is only told.
    """
    rs = p11_raw_session
    mechanism = _mechanism_or_skip(rs, CKM_SHA256, CKF_DIGEST)
    packed = mech_simple(mechanism)
    digest = _Atomic(rs, "C_DigestAtomic", packed, mechanism)
    require_ok(
        *(rs.raw.C_DigestInit(rs.sh, packed.byref()), "start"),
        operation="C_DigestInit",
        mechanism=mechanism,
    )
    rv = rs.raw.C_DigestUpdate(rs.sh, *_given((_DATA,)))
    require_ok(rv, "a part", operation="C_DigestUpdate", mechanism=mechanism)
    rv, output, _ = digest.answer(b"in between")
    if rv == CKR_OK:
        digest.same(output, hashlib.sha256(b"in between").digest(), "beside a running digest")
    else:
        digest.refused(rv, (), "beside a running digest")
    out, size = (CK_BYTE * 64)(), CK_ULONG(64)
    rv = rs.raw.C_DigestFinal(rs.sh, out, byref(size))
    what = "the end of a digest after C_DigestAtomic"
    if rv == CKR_OPERATION_NOT_INITIALIZED:
        note(f"{mechanism}: C_DigestAtomic ends a running digest", ComplianceLevel.EXTENDED)
        return
    require_ok(rv, what, operation="C_DigestFinal", mechanism=mechanism)
    output = output_bytes("C_DigestFinal", out, size.value)
    digest.same(output, hashlib.sha256(_DATA).digest(), what)


@pytest.mark.parametrize(
    "function, mechanism, flag, use",
    [
        pytest.param(f"C_{name}Atomic", mechanism, flag, name.lower(), id=name, marks=marks)
        for name, mechanism, flag in (
            ("Sign", CKM_SHA256_HMAC, CKF_SIGN),
            ("Verify", CKM_SHA256_HMAC, CKF_VERIFY),
            ("Encrypt", CKM_AES_CBC, CKF_ENCRYPT),
            ("Decrypt", CKM_AES_CBC, CKF_DECRYPT),
        )
        for marks in (_needs(f"C_{name}Atomic"),)
    ],
)
def test_key_without_the_right(
    p11_raw_session: Any, function: str, mechanism: CKM, flag: CKF, use: str
) -> None:
    """The draft: the attribute of the key for the use "MUST be CK_TRUE"."""
    rs = p11_raw_session
    _mechanism_or_skip(rs, mechanism, flag)
    uses = {_OTHER_USE[use]: True, use: False}
    is_cipher = mechanism == CKM_AES_CBC
    kind, value = (CKK_AES, _AES_KEY) if is_cipher else (CKK_GENERIC_SECRET, _MAC_KEY)
    packed = mech_bytes(mechanism, _IV) if is_cipher else mech_simple(mechanism)
    with _secret_key(rs, kind, value, **uses) as key:
        atomic = _Atomic(rs, function, packed, mechanism, key)
        if use == "verify":
            rv = atomic.call(*_given((_DATA, hmac.digest(_MAC_KEY, _DATA, "sha256"))))
        else:
            rv = atomic.answer(*((None, bytes(32)) if is_cipher else (_DATA,)))[0]
    what = f"a key without {_ATTRIBUTES[use]}"
    atomic.refused(rv, (CKR_KEY_FUNCTION_NOT_PERMITTED,), what)


_OTHER_USE = {"sign": "verify", "verify": "sign", "encrypt": "decrypt", "decrypt": "encrypt"}


# -- search -------------------------------------------------------------------------------


def _search_ok(rv: int, what: str, function: str) -> None:
    try:
        expect_rv(rv, CKR_OK, context=f"{function}: {what}", operation=function)
    except CkrAssertionError as exc:
        xfail_if_known_ckr(exc, CIPHER_OP_RUNTIME_REJECT_RVS, f"{function}: {what}")
        raise


@_needs("C_FindObjectsAtomic")
@pytest.mark.parametrize("room", (10, 3, 2), ids=("room", "exact", "too-small"))
def test_search(p11_raw_session: Any, room: int) -> None:
    """All objects that fit are found, and no other. Afterwards no search is active.

    With less room the call may give what fits, like C_FindObjects, or say that the buffer is
    too small: the draft names that code, and does not say which of the two it means.
    """
    rs = p11_raw_session
    label = new_object_label().encode()
    wanted = template(attr_bytes(CKA_LABEL, label))
    keys: list[int] = []
    try:
        for name in (label, label, label, label + b"x"):
            attrs = {CKA_TOKEN: False, CKA_LABEL: name}
            keys.append(import_secret_key_negotiated(rs, CKK_GENERIC_SECRET, _MAC_KEY, attrs=attrs))
        found, count = (CK_OBJECT_HANDLE * room)(), CK_ULONG(room)
        call = rs.raw.C_FindObjectsAtomic
        rv = call(rs.sh, wanted.ptr, wanted.count, found, room, byref(count))
        after = rs.raw.C_FindObjectsInit(rs.sh, wanted.ptr, wanted.count)
        rs.raw.C_FindObjectsFinal(rs.sh)
    finally:
        for key in keys:
            destroy_quietly(rs.raw, rs.sh, key)
    what = f"3 objects with room for {room}"
    if room >= 3 or rv != CKR_BUFFER_TOO_SMALL:
        _search_ok(rv, what, "C_FindObjectsAtomic")
        handles = found[: fitting("C_FindObjectsAtomic", room, count.value, "handles")]
        right = len(set(handles) & set(keys[:3]))
        if not right == len(handles) == min(room, 3):
            text = f"C_FindObjectsAtomic: {what}: {count.value} found, and {right} of them fit"
            C.fail_as(
                "wrong_result",
                kind="metadata",
                label="C_FindObjectsAtomic",
                operation="C_FindObjectsAtomic",
                source=_FROM,
                summary=text,
            )
    what = "a search after an atomic one"
    if after == CKR_OPERATION_ACTIVE:
        C.xfail_as(
            "honest_deviation",
            label=what,
            operation="C_FindObjectsInit",
            actual=after,
            summary=f"{what}: {ckr_name(after)}; an atomic call leaves no operation behind",
        )
    _search_ok(after, what, "C_FindObjectsInit")
