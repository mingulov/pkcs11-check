"""The in-memory token with the composite signatures of the PKCS #11 3.3 draft.

As for the KEMs, its algorithms are the software that the tests compare a module with.
"""

from __future__ import annotations

import ctypes
import sys
from typing import Any

from cryptography.exceptions import InvalidSignature

from pkcs11_check.raw.draft33 import (
    CKK_COMP_SIG,
    CKM_COMP_SIG,
    CKM_COMP_SIG_EXTERNAL_HASH,
    CKM_COMP_SIG_KEY_PAIR_GEN,
)
from pkcs11_check.raw.types_std import (
    CK_SIGN_ADDITIONAL_CONTEXT,
    CK_ULONG,
    CKA_KEY_TYPE,
    CKA_PARAMETER_SET,
    CKA_SENSITIVE,
    CKA_VALUE,
    CKF_GENERATE_KEY_PAIR,
    CKF_SIGN,
    CKF_VERIFY,
    CKR_BUFFER_TOO_SMALL,
    CKR_DATA_LEN_RANGE,
    CKR_FUNCTION_FAILED,
    CKR_MECHANISM_PARAM_INVALID,
    CKR_OK,
    CKR_PARAMETER_SET_NOT_SUPPORTED,
    CKR_SIGNATURE_INVALID,
    CKR_TEMPLATE_INCONSISTENT,
)
from pkcs11_check.testcases._composite_keys import _ML_DSA_SIZES
from pkcs11_check.testcases._draft_signatures import DRAFT_SIGNATURES, DraftSignature
from tests._draft_token import DraftToken
from tests._fake_token import decode_template

_BY_NUMBER = {scheme.number: scheme for scheme in DRAFT_SIGNATURES}


class DraftSignatureToken(DraftToken):
    """Each name in ``bugs`` switches on one difference; ``only`` names the sets it has."""

    def __init__(self, *bugs: str, only: tuple[str, ...] | None = None) -> None:
        offers = [CKM_COMP_SIG_KEY_PAIR_GEN, CKM_COMP_SIG]
        if "no_hash_form" not in bugs:
            offers.append(CKM_COMP_SIG_EXTERNAL_HASH)
        super().__init__(*bugs, offers=tuple(map(int, offers)))
        self.only = only
        self._now: dict[str, Any] = {}

    def _flags(self, mechanism: int) -> int:
        if mechanism == CKM_COMP_SIG_KEY_PAIR_GEN:
            return int(CKF_GENERATE_KEY_PAIR)
        return int(CKF_SIGN | CKF_VERIFY)

    def _scheme(self, attrs: dict[int, Any]) -> DraftSignature | None:
        scheme = _BY_NUMBER[int.from_bytes(attrs[int(CKA_PARAMETER_SET)], sys.byteorder)]
        return scheme if self.only is None or scheme.name in self.only else None

    def C_GenerateKeyPair(  # noqa: N802
        self, _sh: int, _mech: Any, tmpl: Any, count: int, tmpl2: Any, count2: int, *out: Any
    ) -> int:
        public = dict(decode_template(tmpl, count))
        scheme = self._scheme(public)
        if scheme is None:
            return int(CKR_PARAMETER_SET_NOT_SUPPORTED)
        key = scheme.new_key()
        common: dict[Any, Any] = {
            int(CKA_KEY_TYPE): bytes(CK_ULONG(CKK_COMP_SIG)),
            int(CKA_PARAMETER_SET): public[int(CKA_PARAMETER_SET)],
            "scheme": scheme,
        }
        self._store({**public, **common, int(CKA_VALUE): key.public}, out[0])
        private = {**dict(decode_template(tmpl2, count2)), "value": key.private}
        return self._store({**private, **common, int(CKA_SENSITIVE): b"\x01"}, out[1])

    def C_CreateObject(self, _sh: int, tmpl: Any, count: int, out: Any) -> int:  # noqa: N802
        attrs: dict[Any, Any] = dict(decode_template(tmpl, count))
        attrs["scheme"] = self._scheme(attrs)
        if attrs["scheme"] is None:
            return int(CKR_PARAMETER_SET_NOT_SUPPORTED)
        if "imports_nothing" in self.bugs:
            return int(CKR_TEMPLATE_INCONSISTENT)
        attrs["value"] = attrs[int(CKA_VALUE)]
        return self._store(attrs, out)

    def _begin(self, mech: Any, key: int) -> int:
        context = b""
        if mech._obj.pParameter:
            kind = ctypes.POINTER(CK_SIGN_ADDITIONAL_CONTEXT)
            params = ctypes.cast(mech._obj.pParameter, kind).contents
            context = ctypes.string_at(params.pContext, params.ulContextLen)
            if len(context) > 255:
                if "takes_a_long_context" not in self.bugs:
                    return int(CKR_MECHANISM_PARAM_INVALID)
                context = context[:255]
        if "forgets_the_context" in self.bugs:
            context = b""
        attrs = self.objects[key]
        self._now = {
            "scheme": attrs["scheme"].software,
            "key": attrs.get("value", attrs.get(int(CKA_VALUE))),
            "context": context,
            "is_hashed": int(mech._obj.mechanism) == CKM_COMP_SIG_EXTERNAL_HASH,
            "data": b"",
        }
        return int(CKR_OK)

    def _digest(self) -> bytes | None:
        """The hash of the message, or None for one of a wrong length."""
        data: bytes = self._now["data"]
        if "keeps_the_last_part" in self.bugs:
            data = self._now.get("last", data)
        if not self._now["is_hashed"]:
            return bytes(self._now["scheme"].hash_of(data))
        wanted = len(self._now["scheme"].hash_of(b""))
        if len(data) == wanted:
            return data
        return data.ljust(wanted, b"\0")[:wanted] if "takes_any_hash" in self.bugs else None

    def C_SignInit(self, _sh: int, mech: Any, key: int) -> int:  # noqa: N802
        return int(CKR_FUNCTION_FAILED) if "signs_nothing" in self.bugs else self._begin(mech, key)

    def C_VerifyInit(self, _sh: int, mech: Any, key: int) -> int:  # noqa: N802
        return self._begin(mech, key)

    def C_SignUpdate(self, _sh: int, data: Any, length: int) -> int:  # noqa: N802
        self._now["last"] = ctypes.string_at(data, length)
        self._now["data"] += self._now["last"]
        return int(CKR_OK)

    def C_Sign(self, sh: int, data: Any, length: int, out: Any, room: Any) -> int:  # noqa: N802
        self._now["data"] = ctypes.string_at(data, length) if length else b""
        return self.C_SignFinal(sh, out, room)

    def C_SignFinal(self, _sh: int, out: Any, room: Any) -> int:  # noqa: N802
        digest = self._digest()
        if digest is None:
            return int(CKR_DATA_LEN_RANGE)
        signature = self._now.get("signature") or self._now["scheme"].sign(
            self._now["key"], digest, self._now["context"]
        )
        self._now["signature"] = signature
        if "half_a_signature" in self.bugs:
            signature = signature[: self._now["scheme"].first_signature_size]
        given, room._obj.value = room._obj.value, len(signature)
        if not out:
            return int(CKR_OK)
        if given < len(signature):
            return int(CKR_BUFFER_TOO_SMALL)
        ctypes.memmove(out, signature, len(signature))
        return int(CKR_OK)

    def C_Verify(  # noqa: N802
        self, _sh: int, data: Any, length: int, signature: Any, size: int
    ) -> int:
        self._now["data"] = ctypes.string_at(data, length) if length else b""
        given, scheme = ctypes.string_at(signature, size), self._now["scheme"]
        digest = self._digest()
        if digest is None:
            return int(CKR_DATA_LEN_RANGE)
        try:
            right = scheme.verify(self._now["key"], digest, given, self._now["context"])
        except ValueError:
            right = False
        if not right and "checks_one_part" in self.bugs:
            right = self._first_is_right(digest, given)
        if right:
            return int(CKR_OK)
        if "undefined_code_for_a_short_one" in self.bugs:
            short = size < scheme.first_signature_size
            return 0x1234 if short else int(CKR_FUNCTION_FAILED)
        other = "invalid_other_code" in self.bugs
        return int(CKR_FUNCTION_FAILED if other else CKR_SIGNATURE_INVALID)

    def _first_is_right(self, digest: bytes, signature: bytes) -> bool:
        """What a module does that looks at the ML-DSA part only."""
        scheme = self._now["scheme"]
        public = self._now["key"][: _ML_DSA_SIZES[scheme.level][0]]
        data = scheme._representative(digest, self._now["context"])
        try:
            scheme._first_public.from_public_bytes(public).verify(
                signature[: scheme.first_signature_size], data, scheme.label
            )
        except (InvalidSignature, ValueError):
            return False
        return True
