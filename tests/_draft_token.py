"""The in-memory token with KMAC and SHAKE of the PKCS #11 3.3 draft, for contract tests."""

from __future__ import annotations

import ctypes
import hashlib
import hmac
import sys
from typing import Any

from pkcs11_check.raw.draft33 import (
    CK_IKE2_PRF_MULTI_KEY_DERIVE_PARAMS,
    CK_IKE2_PRF_RESUME_DERIVE_PARAMS,
    CKM_IKE2_PRF_MULTI_KEY_DERIVE,
    CKM_IKE2_PRF_RESUME_DERIVE,
    CKM_KMAC128,
    CKM_KMAC256,
    CKM_SHAKE_128,
    CKM_SHAKE_256,
)
from pkcs11_check.raw.types_std import (
    CK_KMAC_PARAMS,
    CKA_SIGN,
    CKA_VALUE,
    CKA_VALUE_LEN,
    CKA_VERIFY,
    CKF_DERIVE,
    CKF_DIGEST,
    CKF_SIGN,
    CKF_VERIFY,
    CKM_SHA256_HMAC,
    CKM_SHA384_HMAC,
    CKM_SHA512_HMAC,
    CKM_SHA_1_HMAC,
    CKR_ARGUMENTS_BAD,
    CKR_EXCEEDED_MAX_ITERATIONS,
    CKR_FUNCTION_FAILED,
    CKR_KEY_HANDLE_INVALID,
    CKR_KEY_INDIGESTIBLE,
    CKR_KEY_SIZE_RANGE,
    CKR_MECHANISM_INVALID,
    CKR_MECHANISM_PARAM_INVALID,
    CKR_OK,
    CKR_OPERATION_ACTIVE,
    CKR_OPERATION_NOT_INITIALIZED,
    CKR_SIGNATURE_INVALID,
    CKR_SIGNATURE_LEN_RANGE,
    CKR_TEMPLATE_INCOMPLETE,
    CKR_TEMPLATE_INCONSISTENT,
)
from pkcs11_check.testcases._keccak import kmac
from tests._fake_token import FakeToken, decode_template

_KMAC = {int(CKM_KMAC128): 128, int(CKM_KMAC256): 256}
_SHAKE = {int(CKM_SHAKE_128): hashlib.shake_128, int(CKM_SHAKE_256): hashlib.shake_256}
_IKE2 = (int(CKM_IKE2_PRF_MULTI_KEY_DERIVE), int(CKM_IKE2_PRF_RESUME_DERIVE))
_HASH_OF = {
    int(CKM_SHA_1_HMAC): "sha1",
    int(CKM_SHA256_HMAC): "sha256",
    int(CKM_SHA384_HMAC): "sha384",
    int(CKM_SHA512_HMAC): "sha512",
}
_FUNCTIONS = ("Init", "", "Update", "Extract", "Final", "KeyValue")


class DraftToken(FakeToken):
    """Each name in ``bugs`` switches on one difference from the draft."""

    def __init__(self, *bugs: str, offers: tuple[int, ...] | None = None) -> None:
        super().__init__(*bugs)
        self.offers = tuple(map(int, offers)) if offers is not None else (*_KMAC, *_SHAKE, *_IKE2)
        self._xof: dict[str, Any] | None = None
        self._mac: dict[str, Any] | None = None

    # -- session wrapper ---------------------------------------------------
    def available_function_names(self) -> set[str]:
        return {f"C_DigestXof{name}" for name in _FUNCTIONS}

    def advertised_mechanism_id(self, mechanism: int) -> int | None:
        return mechanism if mechanism in self.offers else None

    def has_mechanism_flag(self, mechanism: str | int, flag: int) -> bool:
        return bool(self._flags(int(mechanism)) & flag)

    def _flags(self, mechanism: int) -> int:
        if "other_use" in self.bugs:
            return int(CKF_DERIVE)
        if mechanism in _IKE2:
            return int(CKF_DERIVE)
        if "no_sign" in self.bugs or mechanism in _SHAKE:
            return int(CKF_DIGEST)
        return int(CKF_SIGN | CKF_VERIFY)

    def C_GetMechanismInfo(self, _slot: int, mechanism: int, info: Any) -> int:  # noqa: N802
        info._obj.ulMinKeySize, info._obj.ulMaxKeySize = 0, 0
        info._obj.flags = self._flags(int(mechanism))
        return int(CKR_OK)

    # -- any length --------------------------------------------------------
    def _start(self, mech: Any, use: Any) -> tuple[int, dict[str, Any] | None]:
        number = int(mech._obj.mechanism)
        state: dict[str, Any] = {"number": number, "data": b"", "given": 0, "length": 0}
        if number in _KMAC:
            params = ctypes.cast(mech._obj.pParameter, ctypes.POINTER(CK_KMAC_PARAMS)).contents
            if use is not None:
                if not params.ulMacLength and "zero_length" not in self.bugs:
                    return int(CKR_MECHANISM_PARAM_INVALID), None
                rv = self._allows(params.hKey, use, number)
                if rv != CKR_OK and "no_rights" not in self.bugs:
                    return rv, None
            size = params.ulCustomizationStringLen
            custom = ctypes.string_at(params.pCustomizationString, size) if size else b""
            state |= {"length": params.ulMacLength, "custom": custom}
            state["key"] = self.objects[params.hKey][int(CKA_VALUE)]
        return int(CKR_OK), state

    def _whole(self, state: dict[str, Any], length: int) -> bytes:
        if state["number"] in _SHAKE:
            return bytes(_SHAKE[state["number"]](state["data"]).digest(length))
        fixed = state["length"]
        args = (state["key"], state["data"], fixed or length, state["custom"])
        return kmac(_KMAC[state["number"]], *args, xof=not fixed)[:length]

    def C_DigestXofInit(self, _sh: int, mech: Any) -> int:  # noqa: N802
        if mech is None:
            if "keeps_operation" not in self.bugs:
                self._xof = None
            return int(CKR_OK)
        if self._xof is not None and "keeps_operation" in self.bugs:
            return int(CKR_OK)
        if self._xof is not None and "second_start" not in self.bugs:
            return int(CKR_OPERATION_ACTIVE)
        if int(mech._obj.mechanism) not in self.offers and "any_digest" not in self.bugs:
            return int(CKR_MECHANISM_INVALID)
        rv, self._xof = self._start(mech, None)
        return rv

    def C_DigestXofUpdate(self, _sh: int, data: Any, length: int) -> int:  # noqa: N802
        if self._xof is None:
            return int(CKR_OK if "never_ends" in self.bugs else CKR_OPERATION_NOT_INITIALIZED)
        if self._xof["given"]:
            late = "late_input_other_code" in self.bugs
            return int(CKR_ARGUMENTS_BAD if late else CKR_EXCEEDED_MAX_ITERATIONS)
        self._xof["data"] += bytes(data)[:length]
        return int(CKR_OK)

    def C_DigestXofExtract(self, _sh: int, out: Any, length: int) -> int:  # noqa: N802
        state = self._xof
        if state is None:
            return int(CKR_OPERATION_NOT_INITIALIZED)
        end = state["given"] + length
        if state["length"] and end > state["length"] and "too_much" not in self.bugs:
            return int(CKR_ARGUMENTS_BAD)
        output = self._whole(state, end) if end <= (state["length"] or end) else bytes(end)
        start = 0 if "starts_again" in self.bugs else state["given"]
        ctypes.memmove(out, output[start : start + length], length)
        state["given"] = end
        return int(CKR_OK)

    def C_DigestXofFinal(self, sh: int, out: Any, length: int) -> int:  # noqa: N802
        rv = self.C_DigestXofExtract(sh, out, length) if length or self._xof is None else CKR_OK
        self._xof = None
        return int(rv)

    def C_DigestXof(  # noqa: N802
        self, sh: int, data: Any, size: int, out: Any, length: int
    ) -> int:
        if self._xof is not None and self._xof["data"] and "one_call_later" not in self.bugs:
            return int(CKR_OPERATION_ACTIVE)
        rv = self.C_DigestXofUpdate(sh, data, size)
        return rv or self.C_DigestXofFinal(sh, out, length)

    def C_DigestXofKeyValue(self, sh: int, key: int) -> int:  # noqa: N802
        if "indigestible" in self.bugs:
            return int(CKR_KEY_INDIGESTIBLE)
        value = self.objects[key][int(CKA_VALUE)]
        value = value[::-1] if "wrong_key_value" in self.bugs else value
        return self.C_DigestXofUpdate(sh, value, len(value))

    # -- MAC ---------------------------------------------------------------
    def C_SignInit(self, _sh: int, mech: Any, _key: int) -> int:  # noqa: N802
        rv, self._mac = self._start(mech, CKA_SIGN)
        return rv

    def C_SignUpdate(self, _sh: int, data: Any, length: int) -> int:  # noqa: N802
        assert self._mac is not None
        self._mac["data"] += bytes(data)[:length]
        return int(CKR_OK)

    def C_Sign(self, sh: int, data: Any, length: int, out: Any, room: Any) -> int:  # noqa: N802
        if out is None:
            return self.C_SignFinal(sh, None, room)
        return self.C_SignUpdate(sh, data, length) or self.C_SignFinal(sh, out, room)

    def C_SignFinal(self, _sh: int, out: Any, room: Any) -> int:  # noqa: N802
        assert self._mac is not None
        size = getattr(room, "_obj", room)
        size.value = self._mac["length"]
        if out is not None:
            mac = self._whole(self._mac, self._mac["length"])
            ctypes.memmove(out, mac, len(mac))
        return int(CKR_OK)

    def C_VerifyInit(self, _sh: int, mech: Any, _key: int) -> int:  # noqa: N802
        rv, self._mac = self._start(mech, CKA_VERIFY)
        return rv

    def C_Verify(  # noqa: N802
        self, _sh: int, data: Any, length: int, mac: Any, size: int
    ) -> int:
        state = self._mac
        assert state is not None
        state["data"] = bytes(data)[:length]
        wanted = 32 if "cut_mac" in self.bugs and state["length"] == 16 else state["length"]
        if "cut_mac" not in self.bugs and size != wanted:
            return int(CKR_SIGNATURE_LEN_RANGE)
        right = kmac(_KMAC[state["number"]], state["key"], state["data"], wanted, state["custom"])
        return int(CKR_OK if right.startswith(bytes(mac)[:size]) else CKR_SIGNATURE_INVALID)

    # -- IKEv2 -------------------------------------------------------------
    def C_DeriveKey(  # noqa: N802
        self, _sh: int, mech: Any, base: int, tmpl: Any, count: int, out: Any
    ) -> int:
        several = int(mech._obj.mechanism) == _IKE2[0]
        kind = CK_IKE2_PRF_MULTI_KEY_DERIVE_PARAMS if several else CK_IKE2_PRF_RESUME_DERIVE_PARAMS
        params = ctypes.cast(mech._obj.pParameter, ctypes.POINTER(kind)).contents
        nonces = ctypes.string_at(params.pNi, params.ulNiLen)
        nonces += ctypes.string_at(params.pNr, params.ulNrLen)
        template = dict(decode_template(tmpl, count))
        size = template.get(int(CKA_VALUE_LEN))
        name, more = _HASH_OF[params.prfMechanism], several and bool(params.bPrfPlus)
        block = hashlib.new(name).digest_size
        if several:
            handles = [params.phSK[i] for i in range(params.ulNumKeys)]
            if "leaves_out_a_key" in self.bugs:
                handles = [handle for handle in handles if handle in self.objects]
            if any(handle not in self.objects for handle in handles):
                return int(CKR_KEY_HANDLE_INVALID)
            if not handles and "needs_no_key" not in self.bugs:
                return int(CKR_MECHANISM_PARAM_INVALID)
            secrets = [self.objects[handle][int(CKA_VALUE)] for handle in handles] or [b""]
            if "last_key_first" in self.bugs:
                secrets.reverse()
            data = secrets[0] + nonces + b"".join(secrets[1:])
        else:
            data = b"Resumption" + nonces
            if size is not None and "takes_a_length" not in self.bugs:
                return int(CKR_TEMPLATE_INCONSISTENT)
        if more and size is None:
            return int(CKR_TEMPLATE_INCOMPLETE)
        length = block if size is None else int.from_bytes(size, sys.byteorder)
        if length > (255 if more else 1) * block:
            return int(
                CKR_FUNCTION_FAILED if "size_other_code" in self.bugs else CKR_KEY_SIZE_RANGE
            )
        key, value, last = self.objects[base][int(CKA_VALUE)], b"", b""
        for number in range(1, -(-length // block) + 1):
            last = hmac.digest(key, last + data + bytes([number]) if more else data, name)
            value += last
        return self._store({**template, int(CKA_VALUE): value[:length]}, out)
