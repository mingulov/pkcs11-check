"""The in-memory token with SM3 and SM4 under numbers of its own, for contract tests."""

from __future__ import annotations

import ctypes
import hmac
from typing import Any

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.hmac import HMAC

from pkcs11_check.raw.types_std import (
    CK_AES_CCM_PARAMS,
    CK_AES_CTR_PARAMS,
    CK_AES_GCM_PARAMS,
    CK_ULONG,
    CKA_DECRYPT,
    CKA_ENCRYPT,
    CKA_KEY_TYPE,
    CKA_VALUE,
    CKA_VALUE_LEN,
    CKA_VERIFY,
    CKR_BUFFER_TOO_SMALL,
    CKR_DEVICE_ERROR,
    CKR_ENCRYPTED_DATA_INVALID,
    CKR_MECHANISM_INVALID,
    CKR_OK,
    CKR_SIGNATURE_INVALID,
    CKR_SIGNATURE_LEN_RANGE,
    CKR_TEMPLATE_INCOMPLETE,
)
from tests._fake_token import FakeToken, decode_template

_NAMES = ("SM3", "SM3_HMAC", "SM3_HMAC_GENERAL", "SM4_KEY_GEN", "SM4_ECB", "SM4_CBC")
#: The numbers that this module has given to its mechanisms and to its key type.
NUMBERS = {
    f"CKM_{name}": 0x80005300 + at
    for at, name in enumerate((*_NAMES, "SM4_CTR", "SM4_GCM", "SM4_CCM"))
}
KEY_TYPE = 0x80000053
_BY_NUMBER = {number: name.removeprefix("CKM_") for name, number in NUMBERS.items()}


def sm3(data: bytes) -> bytes:
    context = hashes.Hash(hashes.SM3())
    context.update(data)
    return context.finalize()


def _bytes(address: Any, length: int) -> bytes:
    return ctypes.string_at(address, length) if length else b""


def _block(key: bytes, block: bytes) -> bytes:
    return Cipher(algorithms.SM4(key), modes.ECB()).encryptor().update(block)  # nosec B305


def _ccm(key: bytes, nonce: bytes, associated: bytes, text: bytes, size: int) -> bytes:
    """The tag of NIST SP 800-38C, before it is encrypted."""
    room = 15 - len(nonce)
    flags = (0x40 if associated else 0) | ((size - 2) // 2) << 3 | (room - 1)
    blocks = bytes([flags]) + nonce + len(text).to_bytes(room, "big")
    if associated:
        blocks += len(associated).to_bytes(2, "big") + associated
        blocks += bytes(-len(blocks) % 16)
    blocks += text + bytes(-len(text) % 16)
    state = bytes(16)
    for at in range(0, len(blocks), 16):
        state = _block(key, bytes(a ^ b for a, b in zip(state, blocks[at : at + 16], strict=True)))
    return state[:size]


class SmToken(FakeToken):
    """Each name in ``bugs`` switches on one fault. ``lacks``: mechanisms it does not offer."""

    def __init__(self, *bugs: str, lacks: tuple[str, ...] = ()) -> None:
        super().__init__(*bugs, absent=lacks)
        self._use: dict[str, Any] = {}

    def has_mechanism_flag(self, mechanism: str | int, _flag: int) -> bool:
        return self.has_mechanism(str(mechanism))

    # -- SM3 ---------------------------------------------------------------
    def C_DigestInit(self, _sh: int, mech: Any) -> int:  # noqa: N802
        if _BY_NUMBER.get(int(mech._obj.mechanism)) != "SM3":
            return int(CKR_MECHANISM_INVALID)
        self._use = {"data": b""}
        return int(CKR_DEVICE_ERROR if "device_error" in self.bugs else CKR_OK)

    def C_DigestUpdate(self, _sh: int, data: Any, length: int) -> int:  # noqa: N802
        self._use["data"] += bytes(data)[:length]
        return int(CKR_OK)

    def C_DigestFinal(self, _sh: int, out: Any, out_len: Any) -> int:  # noqa: N802
        made = sm3(self._use["data"])
        if "wrong_hash" in self.bugs:
            made = bytes(32)
        return self._give(made, out, out_len)

    def C_Digest(  # noqa: N802
        self, sh: int, data: Any, length: int, out: Any, out_len: Any
    ) -> int:
        self._use["data"] = bytes(data)[:length]
        return self.C_DigestFinal(sh, out, out_len)

    @staticmethod
    def _give(made: bytes, out: Any, out_len: Any) -> int:
        room, out_len._obj.value = out_len._obj.value, len(made)
        if out:
            if room < len(made):
                return int(CKR_BUFFER_TOO_SMALL)
            ctypes.memmove(out, made, len(made))
        return int(CKR_OK)

    # -- HMAC --------------------------------------------------------------
    def C_VerifyInit(self, _sh: int, mech: Any, key: int) -> int:  # noqa: N802
        size = 32
        if _BY_NUMBER[int(mech._obj.mechanism)].endswith("GENERAL"):
            size = ctypes.cast(mech._obj.pParameter, ctypes.POINTER(CK_ULONG))[0]
        self._use = {"key": self.objects[key][int(CKA_VALUE)], "size": size}
        return self._allows(key, CKA_VERIFY, int(mech._obj.mechanism))

    def C_Verify(  # noqa: N802
        self, _sh: int, data: Any, length: int, mac: Any, mac_length: int
    ) -> int:
        context = HMAC(self._use["key"], hashes.SM3())
        context.update(bytes(data)[:length])
        wanted, given = context.finalize()[: self._use["size"]], bytes(mac)[:mac_length]
        if "every_mac_is_right" in self.bugs:
            return int(CKR_OK)
        if "no_mac_is_right" in self.bugs:
            return int(CKR_SIGNATURE_INVALID)
        if len(given) != len(wanted):
            return int(CKR_SIGNATURE_LEN_RANGE)
        return int(CKR_OK if hmac.compare_digest(wanted, given) else CKR_SIGNATURE_INVALID)

    # -- SM4 ---------------------------------------------------------------
    def C_GenerateKey(  # noqa: N802
        self, sh: int, mech: Any, tmpl: Any, count: int, out: Any
    ) -> int:
        if "wants_a_length" in self.bugs and int(CKA_VALUE_LEN) not in dict(
            decode_template(tmpl, count)
        ):
            return int(CKR_TEMPLATE_INCOMPLETE)
        rv = super().C_GenerateKey(sh, mech, tmpl, count, out)
        made = self.objects[self._next_handle]
        if "no_key_type" not in self.bugs:
            made[int(CKA_KEY_TYPE)] = bytes(CK_ULONG(KEY_TYPE))
        self._made = getattr(self, "_made", 0) + ("same_key" not in self.bugs)
        made[int(CKA_VALUE)] = bytes([self._made]) * 16
        return rv

    def _cipher_init(self, mech: Any, key: int, usage: int) -> int:
        number, parameter = int(mech._obj.mechanism), mech._obj.pParameter
        rv = self._allows(key, usage, number)
        if rv != CKR_OK:
            return rv
        attrs = self.objects[key]
        assert attrs[int(CKA_KEY_TYPE)] == bytes(CK_ULONG(KEY_TYPE))
        self._use = {"mode": _BY_NUMBER[number], "key": attrs[int(CKA_VALUE)]}
        if self._use["mode"] == "SM4_CBC":
            self._use["iv"] = _bytes(parameter, 16)
        elif self._use["mode"] == "SM4_CTR":
            self._use["iv"] = bytes(ctypes.cast(parameter, ctypes.POINTER(CK_AES_CTR_PARAMS))[0].cb)
        elif self._use["mode"] == "SM4_GCM":
            gcm = ctypes.cast(parameter, ctypes.POINTER(CK_AES_GCM_PARAMS))[0]
            self._use |= {"iv": _bytes(gcm.pIv, gcm.ulIvLen), "size": gcm.ulTagBits // 8}
            self._use["aad"] = _bytes(gcm.pAAD, gcm.ulAADLen)
        elif self._use["mode"] == "SM4_CCM":
            ccm = ctypes.cast(parameter, ctypes.POINTER(CK_AES_CCM_PARAMS))[0]
            self._use |= {"iv": _bytes(ccm.pNonce, ccm.ulNonceLen), "size": ccm.ulMACLen}
            self._use |= {"aad": _bytes(ccm.pAAD, ccm.ulAADLen), "length": ccm.ulDataLen}
        return int(CKR_OK)

    def C_EncryptInit(self, _sh: int, mech: Any, key: int) -> int:  # noqa: N802
        return self._cipher_init(mech, key, CKA_ENCRYPT)

    def C_DecryptInit(self, _sh: int, mech: Any, key: int) -> int:  # noqa: N802
        return self._cipher_init(mech, key, CKA_DECRYPT)

    def _plain_mode(self, given: bytes, encrypts: bool) -> bytes:
        name, iv = self._use["mode"], self._use.get("iv", b"")
        mode: Any = modes.ECB()  # nosec B305
        if name == "SM4_CBC":
            mode = modes.CBC(iv)
        elif name == "SM4_CTR":
            mode = modes.CTR(iv)
        cipher = Cipher(algorithms.SM4(self._use["key"]), mode)
        context: Any = cipher.encryptor() if encrypts else cipher.decryptor()
        return bytes(context.update(given) + context.finalize())

    def _streams(self, text: bytes) -> tuple[bytes, bytes]:
        """The text encrypted, and what the tag is encrypted with, for CCM."""
        nonce = self._use["iv"]
        first = bytes([14 - len(nonce)]) + nonce + bytes(15 - len(nonce))
        cipher = Cipher(algorithms.SM4(self._use["key"]), modes.CTR(first)).encryptor()
        mask = cipher.update(bytes(16))
        return cipher.update(text), mask

    def _seal(self, text: bytes) -> bytes:
        use = self._use
        if use["mode"] == "SM4_GCM":
            context = Cipher(algorithms.SM4(use["key"]), modes.GCM(use["iv"])).encryptor()
            context.authenticate_additional_data(use["aad"])
            made = context.update(text) + context.finalize()
            return bytes(made + context.tag[: use["size"]])
        assert use["length"] == len(text)
        tag = _ccm(use["key"], use["iv"], use["aad"], text, use["size"])
        made, mask = self._streams(text)
        return made + bytes(a ^ b for a, b in zip(tag, mask, strict=False))

    def _open(self, sealed: bytes) -> bytes | None:
        use, size = self._use, self._use["size"]
        body = sealed[: len(sealed) - size]
        if use["mode"] == "SM4_GCM":
            text = Cipher(algorithms.SM4(use["key"]), modes.GCM(use["iv"])).encryptor().update(body)
        else:
            text = self._streams(body)[0]
        good = self._seal(text) == sealed or "every_tag_is_right" in self.bugs
        return text if good else None

    def C_Encrypt(  # noqa: N802
        self, _sh: int, data: Any, length: int, out: Any, out_len: Any
    ) -> int:
        given = bytes(data)[:length]
        aead = self._use["mode"] in ("SM4_GCM", "SM4_CCM")
        made = self._seal(given) if aead else self._plain_mode(given, True)
        if "does_not_encrypt" in self.bugs:
            made = given + made[length:]
        return self._give(made, out, out_len)

    def C_Decrypt(  # noqa: N802
        self, _sh: int, data: Any, length: int, out: Any, out_len: Any
    ) -> int:
        given = bytes(data)[:length]
        aead = self._use["mode"] in ("SM4_GCM", "SM4_CCM")
        made = self._open(given) if aead else self._plain_mode(given, False)
        if made is None:
            return int(CKR_ENCRYPTED_DATA_INVALID)
        if "wrong_text" in self.bugs:
            made = bytes(len(made))
        return self._give(made, out, out_len)
