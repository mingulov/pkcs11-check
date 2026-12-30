"""The in-memory token with the atomic functions of the PKCS #11 3.3 draft."""

from __future__ import annotations

import ctypes
import hashlib
import hmac
from collections.abc import Callable
from typing import Any

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.hashes import SHA256

from pkcs11_check.raw.types_std import (
    CK_GCM_MESSAGE_PARAMS,
    CKA_DECRYPT,
    CKA_ENCRYPT,
    CKA_MODULUS,
    CKA_PUBLIC_EXPONENT,
    CKA_SIGN,
    CKA_SIGN_RECOVER,
    CKA_VALUE,
    CKA_VERIFY,
    CKM_AES_GCM,
    CKM_SHA256_RSA_PKCS,
    CKR_BUFFER_TOO_SMALL,
    CKR_DATA_INVALID,
    CKR_FUNCTION_FAILED,
    CKR_OK,
    CKR_OPERATION_ACTIVE,
    CKR_OPERATION_NOT_INITIALIZED,
    CKR_SIGNATURE_INVALID,
)
from tests._fake_token import FakeToken, decode_template

_NUMBERS = rsa.generate_private_key(65537, 2048)


def _bytes(data: Any, length: int) -> bytes:
    return ctypes.string_at(data, length) if length else b""


class AtomicToken(FakeToken):
    """Each name in ``bugs`` switches on one difference from the draft."""

    def __init__(self, *bugs: str, absent: tuple[str, ...] = ()) -> None:
        super().__init__(*bugs, absent=absent)
        self._digest: Any = None
        self._searching = False

    # -- helpers -----------------------------------------------------------
    def _give(self, output: bytes, out: Any, length: Any) -> int:
        """The convention of section 5.2 for the output."""
        room, length._obj.value = length._obj.value, len(output)
        if not out:
            return int(CKR_OK)
        if room < len(output):
            if "names_no_length" in self.bugs:
                length._obj.value = 0
            if "too_small_is_ok" in self.bugs:
                ctypes.memmove(out, output, room)
                return int(CKR_OK)
            return int(CKR_BUFFER_TOO_SMALL)
        ctypes.memmove(out, output, len(output))
        return int(CKR_OK)

    def _may(self, key: int, usage: Any, mech: Any) -> int:
        if "refuses_all" in self.bugs:
            return int(CKR_FUNCTION_FAILED)
        rv = self._allows(key, usage, mech._obj.mechanism)
        return int(CKR_OK) if "no_rights" in self.bugs else rv

    # -- digest ------------------------------------------------------------
    def C_DigestInit(self, _sh: int, _mech: Any) -> int:  # noqa: N802
        self._digest = hashlib.sha256()
        return int(CKR_OK)

    def C_DigestUpdate(self, _sh: int, data: Any, length: int) -> int:  # noqa: N802
        self._digest.update(_bytes(data, length))
        return int(CKR_OK)

    def C_DigestFinal(self, _sh: int, out: Any, length: Any) -> int:  # noqa: N802
        if self._digest is None:
            return int(CKR_OPERATION_NOT_INITIALIZED)
        return self._give(self._digest.digest(), out, length)

    def C_DigestAtomic(  # noqa: N802
        self, _sh: int, _mech: Any, data: Any, size: int, out: Any, length: Any
    ) -> int:
        if self._digest is not None and "digest_waits" in self.bugs:
            return int(CKR_OPERATION_ACTIVE)
        if "digest_uses_the_running_one" in self.bugs and self._digest is not None:
            self._digest.update(_bytes(data, size))
        elif "digest_ends_the_running_one" in self.bugs:
            self._digest = None
        if out and "digest_clears_first" in self.bugs:
            ctypes.memset(out, 0, 32)
        return self._give(hashlib.sha256(_bytes(data, size)).digest(), out, length)

    # -- signatures --------------------------------------------------------
    def C_GenerateKeyPair(  # noqa: N802
        self, _sh: int, _mech: Any, tmpl: Any, count: int, tmpl2: Any, count2: int, *out: Any
    ) -> int:
        numbers = _NUMBERS.public_key().public_numbers()
        public = {
            int(CKA_MODULUS): numbers.n.to_bytes(256, "big"),
            int(CKA_PUBLIC_EXPONENT): b"\x01\x00\x01",
        }
        self._store({**dict(decode_template(tmpl, count)), **public}, out[0])
        return self._store(dict(decode_template(tmpl2, count2)), out[1])

    def C_SignAtomic(  # noqa: N802
        self, sh: int, mech: Any, key: int, data: Any, size: int, out: Any, length: Any
    ) -> int:
        if rv := self._may(key, CKA_SIGN, mech):
            return rv
        given = _bytes(data, size)
        if "signs_other_data" in self.bugs:
            given += b"!"
        if mech._obj.mechanism == CKM_SHA256_RSA_PKCS:
            signature = _NUMBERS.sign(given, padding.PKCS1v15(), SHA256())
        else:
            signature = hmac.digest(self.objects[key][int(CKA_VALUE)], given, "sha256")
        rv = self._give(signature, out, length)
        if out and rv == CKR_OK and "leaves_an_operation" in self.bugs:
            self.C_SignInit(sh, mech, key)
        if rv == CKR_BUFFER_TOO_SMALL and "waits_after_a_small_buffer" in self.bugs:
            self.C_SignInit(sh, mech, key)
        return rv

    def C_SignRecoverAtomic(  # noqa: N802
        self, _sh: int, mech: Any, key: int, data: Any, size: int, out: Any, length: Any
    ) -> int:
        if rv := self._may(key, CKA_SIGN_RECOVER, mech):
            return rv
        inner = _bytes(data, size)
        if "signs_other_data" in self.bugs:
            inner += b"!"
        block = b"\0\1" + b"\xff" * (253 - len(inner)) + b"\0" + inner
        private = _NUMBERS.private_numbers()
        number = pow(int.from_bytes(block, "big"), private.d, private.public_numbers.n)
        return self._give(number.to_bytes(256, "big"), out, length)

    def C_VerifyAtomic(  # noqa: N802
        self, _sh: int, mech: Any, key: int, data: Any, size: int, mac: Any, length: int
    ) -> int:
        if rv := self._may(key, CKA_VERIFY, mech):
            return rv
        right = hmac.digest(self.objects[key][int(CKA_VALUE)], _bytes(data, size), "sha256")
        given = _bytes(mac, length)
        same = given[1:] == right[1:] if "ignores_the_first_byte" in self.bugs else given == right
        if "refuses_each_mac" in self.bugs:
            same = False
        if same:
            return int(CKR_OK)
        other = "invalid_other_code" in self.bugs
        return int(CKR_FUNCTION_FAILED if other else CKR_SIGNATURE_INVALID)

    # -- ciphers -----------------------------------------------------------
    def _run(
        self, usage: Any, mech: Any, key: int, given: tuple[Any, ...], out: Any, length: Any
    ) -> int:
        """Both directions; *given* is the data beside the message, and the message."""
        if rv := self._may(key, usage, mech):
            return rv
        beside, data = _bytes(*given[:2]), _bytes(*given[2:])
        if "ignores_the_data_beside" in self.bugs:
            beside = b""
        value, opens = self.objects[key][int(CKA_VALUE)], usage == CKA_DECRYPT
        if mech._obj.mechanism != CKM_AES_GCM:
            cipher = Cipher(
                algorithms.AES(value), modes.CBC(ctypes.string_at(mech._obj.pParameter, 16))
            )
            step: Callable[[], Any] = cipher.decryptor if opens else cipher.encryptor
            return self._give(step().update(data), out, length)
        kind = ctypes.POINTER(CK_GCM_MESSAGE_PARAMS)
        params = ctypes.cast(mech._obj.pParameter, kind).contents
        nonce = ctypes.string_at(params.pIv, params.ulIvLen)
        if not opens:
            sealed = AESGCM(value).encrypt(nonce, data, beside)
            if "writes_no_tag" not in self.bugs:
                ctypes.memmove(params.pTag, sealed[-16:], 16)
            return self._give(sealed[:-16], out, length)
        try:
            tag = ctypes.string_at(params.pTag, 16)
            plain = AESGCM(value).decrypt(nonce, data + tag, beside)
        except InvalidTag:
            if "opens_anything" not in self.bugs:
                return int(CKR_DATA_INVALID)
            plain = data
        return self._give(plain, out, length)

    def C_EncryptAtomic(self, _sh: int, mech: Any, key: int, *args: Any) -> int:  # noqa: N802
        return self._run(CKA_ENCRYPT, mech, key, args[:4], *args[4:])

    def C_DecryptAtomic(self, _sh: int, mech: Any, key: int, *args: Any) -> int:  # noqa: N802
        return self._run(CKA_DECRYPT, mech, key, args[:4], *args[4:])

    # -- search ------------------------------------------------------------
    def C_FindObjectsInit(self, sh: int, tmpl: Any, count: int) -> int:  # noqa: N802
        if self._searching:
            return int(CKR_OPERATION_ACTIVE)
        self._searching = True
        return super().C_FindObjectsInit(sh, tmpl, count)

    def C_FindObjectsFinal(self, sh: int) -> int:  # noqa: N802
        self._searching = False
        return super().C_FindObjectsFinal(sh)

    def C_FindObjectsAtomic(  # noqa: N802
        self, sh: int, tmpl: Any, count: int, out: Any, room: int, found: Any
    ) -> int:
        self.C_FindObjectsInit(sh, tmpl, 0 if "finds_all" in self.bugs else count)
        total = len(self._found)
        if room < total and "search_needs_room" in self.bugs:
            self.C_FindObjectsFinal(sh)
            return int(CKR_BUFFER_TOO_SMALL)
        if "finds_one_twice" in self.bugs:
            self._found[1:2] = self._found[:1]
        rv = self.C_FindObjects(sh, out, room, found)
        if "leaves_a_search" not in self.bugs:
            self.C_FindObjectsFinal(sh)
        return rv
