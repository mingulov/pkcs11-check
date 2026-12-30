"""The in-memory token with the KEMs of the PKCS #11 3.3 draft, for contract tests.

Its algorithms are the software that the tests compare a module with. So these contract tests
show what the tests say about a difference, and not that the algorithms are right: that is the
work of `test_draft_software.py`.
"""

from __future__ import annotations

import ctypes
import hashlib
import secrets
import sys
from typing import Any

from cryptography.hazmat.primitives.asymmetric import rsa

from pkcs11_check.raw.types_std import (
    CK_ULONG,
    CKA_DECAPSULATE,
    CKA_ENCAPSULATE,
    CKA_KEY_TYPE,
    CKA_PARAMETER_SET,
    CKA_SEED,
    CKA_SENSITIVE,
    CKA_VALUE,
    CKF_DECAPSULATE,
    CKF_ENCAPSULATE,
    CKF_GENERATE_KEY_PAIR,
    CKK_AES,
    CKR_ATTRIBUTE_VALUE_INVALID,
    CKR_BUFFER_TOO_SMALL,
    CKR_DEVICE_ERROR,
    CKR_FUNCTION_FAILED,
    CKR_FUNCTION_REJECTED,
    CKR_KEY_FUNCTION_NOT_PERMITTED,
    CKR_OK,
    CKR_PARAMETER_SET_NOT_SUPPORTED,
    CKR_TEMPLATE_INCOMPLETE,
    CKR_TEMPLATE_INCONSISTENT,
    CKR_WRAPPED_KEY_INVALID,
    CKR_WRAPPED_KEY_LEN_RANGE,
)
from pkcs11_check.testcases._draft_kems import DRAFT_KEMS, DraftKem
from pkcs11_check.testcases._draft_keys import HostKey
from tests._draft_token import DraftToken
from tests._fake_token import FakeToken, decode_template

_TRUE = b"\x01"
_KEMS = {(int(kem.key_type), kem.number): kem for kem in DRAFT_KEMS}
_PAIRS = {int(kem.key_pair_mechanism): int(kem.key_type) for kem in DRAFT_KEMS}


def _with_exponent_3(kem: DraftKem) -> HostKey:
    """The IETF: the exponent may "vary in size"."""
    software: Any = kem.software
    partner = rsa.generate_private_key(public_exponent=3, key_size=software.keys.bits)
    private = secrets.token_bytes(64) + software.keys.private_bytes(partner)
    return HostKey(software.public_of(private), private)


def _number(value: bytes) -> int:
    return int.from_bytes(value, sys.byteorder)


class DraftKemToken(DraftToken):
    """Each name in ``bugs`` switches on one difference; ``only`` names the sets it has."""

    # HMAC, for a secret that is compared by what it computes.
    C_SignInit = FakeToken.C_SignInit
    C_SignUpdate = FakeToken.C_SignUpdate
    C_Sign = FakeToken.C_Sign
    C_SignFinal = FakeToken.C_SignFinal

    def __init__(self, *bugs: str, only: tuple[str, ...] | None = None) -> None:
        numbers = {int(k.mechanism) for k in DRAFT_KEMS}
        if "only_imports_nothing" not in bugs:
            numbers |= set(_PAIRS)
        super().__init__(*bugs, offers=tuple(numbers))
        self.only = only

    def _flags(self, mechanism: int) -> int:
        if mechanism in _PAIRS:
            return int(CKF_GENERATE_KEY_PAIR)
        return int(CKF_ENCAPSULATE | CKF_DECAPSULATE)

    def _has(self, kem: DraftKem) -> bool:
        return self.only is None or kem.name in self.only

    def _is_public(self, kem: DraftKem, value: bytes) -> bool:
        if kem.public_size is not None and len(value) != kem.public_size:
            return False
        if kem.public_size is None and "ignores_the_end" in self.bugs:
            value = value.removesuffix(b"\0")
        try:
            kem.check_public(value)
        except ValueError:
            return False
        return True

    def _refusal(self) -> int:
        other = "missing_set_other_code" in self.bugs
        return int(CKR_ATTRIBUTE_VALUE_INVALID if other else CKR_PARAMETER_SET_NOT_SUPPORTED)

    def C_GenerateKeyPair(  # noqa: N802
        self, _sh: int, mech: Any, tmpl: Any, count: int, tmpl2: Any, count2: int, *out: Any
    ) -> int:
        public = dict(decode_template(tmpl, count))
        key_type = _PAIRS[int(mech._obj.mechanism)]
        kem = _KEMS[key_type, _number(public[int(CKA_PARAMETER_SET)])]
        if "generates_nothing" in self.bugs:
            return int(CKR_DEVICE_ERROR)
        if not self._has(kem):
            return self._refusal()
        key = _with_exponent_3(kem) if "small_exponent" in self.bugs else kem.new_key()
        value = key.public[:-1] if "short_public" in self.bugs else key.public
        if "damaged_public" in self.bugs:
            value = value[:-1] + bytes([value[-1] ^ 1])
        common = {
            int(CKA_KEY_TYPE): bytes(CK_ULONG(key_type)),
            int(CKA_PARAMETER_SET): public[int(CKA_PARAMETER_SET)],
        }
        if "another_key_type" in self.bugs:
            common[int(CKA_KEY_TYPE)] = bytes(CK_ULONG(CKK_AES))
        if "names_another_set" in self.bugs:
            common[int(CKA_PARAMETER_SET)] = bytes(CK_ULONG(kem.number + 1))
        kept = {"kem": kem, "host": key}
        self._store({**public, **common, **kept, int(CKA_VALUE): value}, out[0])
        private = dict(decode_template(tmpl2, count2)) | {int(CKA_SENSITIVE): _TRUE}
        return self._store({**private, **common, **kept, int(CKA_VALUE): key.private}, out[1])

    def C_CreateObject(self, _sh: int, tmpl: Any, count: int, out: Any) -> int:  # noqa: N802
        attrs = dict(decode_template(tmpl, count))
        kem = _KEMS[_number(attrs[int(CKA_KEY_TYPE)]), _number(attrs[int(CKA_PARAMETER_SET)])]
        if not self._has(kem):
            return self._refusal()
        if "imports_nothing" in self.bugs or "only_imports_nothing" in self.bugs:
            return int(CKR_TEMPLATE_INCONSISTENT)
        value, seed = attrs.get(int(CKA_VALUE)), attrs.get(int(CKA_SEED))
        if int(CKA_DECAPSULATE) not in attrs:
            assert value is not None
            if not self._is_public(kem, value) and "takes_any_length" not in self.bugs:
                late = "refuses_the_use" in self.bugs
                if not late:
                    return int(CKR_ATTRIBUTE_VALUE_INVALID)
            return self._store({**attrs, "kem": kem}, out)
        if seed is None and value is not None and "needs_the_seed" in self.bugs:
            return int(CKR_TEMPLATE_INCOMPLETE)
        if seed is not None:
            seed = bytes(len(seed)) if "ignores_the_seed" in self.bugs and value is None else seed
            value = kem.software.key_pair(seed)[1]  # type: ignore[call-arg]
        return self._store({**attrs, int(CKA_VALUE): value, "kem": kem}, out)

    def _secret_key(self, tmpl: Any, count: int, secret: bytes, out: Any) -> int:
        attrs = {**dict(decode_template(tmpl, count)), int(CKA_VALUE): secret}
        if "hides_values" in self.bugs:
            if int(CKA_SENSITIVE) in attrs:
                return int(CKR_TEMPLATE_INCONSISTENT)
            attrs[int(CKA_SENSITIVE)] = _TRUE
        return self._store(attrs, out)

    def C_EncapsulateKey(  # noqa: N802
        self, _sh: int, _mech: Any, public: int, tmpl: Any, count: int, out: Any, *more: Any
    ) -> int:
        length, handle = more
        attrs = self.objects[public]
        kem: DraftKem = attrs["kem"]
        if attrs.get(int(CKA_ENCAPSULATE)) != _TRUE:
            return int(CKR_KEY_FUNCTION_NOT_PERMITTED)
        if "seals_nothing" in self.bugs:
            return int(CKR_FUNCTION_FAILED)
        value = attrs["host"].public if "host" in attrs else attrs[int(CKA_VALUE)]
        right = self._is_public(kem, value)
        if not right:
            if "takes_any_length" not in self.bugs:
                return int(CKR_FUNCTION_FAILED)
            size = kem.ciphertext_size
            ciphertext, secret = bytes(size), bytes(kem.secret_size)
        else:
            size = kem.ciphertext_size + ("long_ciphertext" in self.bugs)
        room, length._obj.value = length._obj.value, size
        if not out:
            return int(CKR_OK)
        if room < size:
            return int(CKR_BUFFER_TOO_SMALL)
        if right:
            # The DER structure of an RSA key never ends with a zero byte.
            key = value.removesuffix(b"\0") if kem.public_size is None else value
            ciphertext, secret = kem.seal(key)
        if "own_way_to_the_secret" in self.bugs:
            secret = hashlib.sha3_512(secret).digest()[: len(secret)]
        if "wrong_secret" in self.bugs:
            secret = secret[::-1]
        ctypes.memmove(out, ciphertext.ljust(size, b"\0"), size)
        return self._secret_key(tmpl, count, secret, handle)

    def C_DecapsulateKey(  # noqa: N802
        self, _sh: int, _mech: Any, private: int, tmpl: Any, count: int, data: Any, *more: Any
    ) -> int:
        size, handle = more
        kem: DraftKem = self.objects[private]["kem"]
        ciphertext = ctypes.string_at(data, size)
        if len(ciphertext) != kem.ciphertext_size:
            if "takes_any_length" not in self.bugs:
                return int(CKR_WRAPPED_KEY_LEN_RANGE)
            ciphertext = ciphertext.ljust(kem.ciphertext_size, b"\0")[: kem.ciphertext_size]
        try:
            secret = kem.open(self.objects[private][int(CKA_VALUE)], ciphertext)
        except ValueError:
            if "opens_everything" not in self.bugs and "takes_any_length" not in self.bugs:
                other = "other_code_for_damage" in self.bugs
                return int(CKR_FUNCTION_REJECTED if other else CKR_WRAPPED_KEY_INVALID)
            secret = bytes(kem.secret_size)
        if "own_way_to_the_secret" in self.bugs:
            secret = hashlib.sha3_512(secret).digest()[: len(secret)]
        return self._secret_key(tmpl, count, secret, handle)
