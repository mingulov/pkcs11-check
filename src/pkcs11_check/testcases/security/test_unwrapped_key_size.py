"""C_UnwrapKey of a value whose size is wrong for the key type in the template.

PKCS#11 v3.2, C_UnwrapKey: on an inconsistency between the key type, the output of the
unwrapping mechanism or CKA_VALUE_LEN, "the function SHALL return CKR_WRAPPED_KEY_LEN_RANGE".
CKM_AES_KEY_WRAP may drop at most 7 bytes of padding, and the other mechanisms here none.

A module that makes a key anyway lets its user turn the bytes of a strong key into a weak one:
half an AES key becomes a DES key, which can be searched for (Bortolozzo, Centenaro, Focardi,
Steel: "Attacking and Fixing PKCS#11 Security Tokens", CCS 2010, on wrapping and unwrapping
with another type). The bytes of an AES key as DES3 are in ``test_tookan.py``.

The host wraps, so nothing depends on what C_WrapKey does. Afterwards the module unwraps an AES
key of the right size in the same way: else the refusal says nothing about the size.
"""

from __future__ import annotations

from typing import Any

import pytest
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.hazmat.primitives.keywrap import aes_key_wrap, aes_key_wrap_with_padding

from pkcs11_check.classification import fail_as
from pkcs11_check.raw.metadata_std import MECHANISM_NAMES
from pkcs11_check.raw.recipes import destroy_quietly, unwrap_key
from pkcs11_check.raw.rv import CkrAssertionError
from pkcs11_check.raw.types_std import (
    CKA_CLASS,
    CKA_DECRYPT,
    CKA_ENCRYPT,
    CKA_KEY_TYPE,
    CKA_TOKEN,
    CKA_UNWRAP,
    CKA_VALUE_LEN,
    CKA_WRAP,
    CKF_UNWRAP,
    CKK_AES,
    CKK_DES,
    CKM_AES_KEY_WRAP,
    CKM_AES_KEY_WRAP_KWP,
    CKM_RSA_PKCS,
    CKO_SECRET_KEY,
    CKR_OK,
    CKR_WRAPPED_KEY_LEN_RANGE,
)
from pkcs11_check.testcases._key_pairs import KeyUse
from pkcs11_check.testcases._known_keys import known_wrapping_key
from pkcs11_check.testcases._rsa_export import read_rsa_public_key_or_xfail
from pkcs11_check.testcases._well_formed import judge_valid_start
from pkcs11_check.testcases.conftest import (
    classify_refusal,
    gen_rsa_keypair_or_xfail,
    skip_unless_mechanism_flag,
)

pytestmark = [pytest.mark.security, pytest.mark.keymgmt, pytest.mark.wrap]

_TYPES = {int(CKK_AES): "AES", int(CKK_DES): "DES"}
_DES = ("DES_ECB", "DES_CBC", "DES_KEY_GEN")
_RIGHT_SIZE = 16  # an AES key

CASES = [
    pytest.param(int(CKM_AES_KEY_WRAP), int(CKK_DES), 16, None, id="aes_kw-des-16"),
    pytest.param(int(CKM_AES_KEY_WRAP), int(CKK_AES), 40, None, id="aes_kw-aes-40"),
    pytest.param(int(CKM_AES_KEY_WRAP_KWP), int(CKK_AES), 15, None, id="aes_kwp-aes-15"),
    pytest.param(int(CKM_AES_KEY_WRAP_KWP), int(CKK_DES), 16, None, id="aes_kwp-des-16"),
    pytest.param(int(CKM_RSA_PKCS), int(CKK_AES), 15, None, id="rsa_pkcs-aes-15"),
    pytest.param(int(CKM_RSA_PKCS), int(CKK_DES), 16, None, id="rsa_pkcs-des-16"),
    pytest.param(int(CKM_AES_KEY_WRAP), int(CKK_AES), 16, 32, id="aes_kw-aes-16-as-32"),
    pytest.param(int(CKM_AES_KEY_WRAP), int(CKK_AES), 32, 16, id="aes_kw-aes-32-as-16"),
    pytest.param(int(CKM_AES_KEY_WRAP_KWP), int(CKK_AES), 16, 32, id="aes_kwp-aes-16-as-32"),
    pytest.param(int(CKM_RSA_PKCS), int(CKK_AES), 16, 32, id="rsa_pkcs-aes-16-as-32"),
]


class _Wrapping:
    """One wrapping key of the module that the host can wrap for."""

    def __init__(self, rs: Any, p11_config: Any, mechanism: int) -> None:
        self.rs, self.mechanism = rs, mechanism
        self.value: bytes | None = None
        self.public: rsa.RSAPublicKey | None = None
        if mechanism == CKM_RSA_PKCS:
            self.handles = gen_rsa_keypair_or_xfail(
                rs,
                needs=KeyUse.WRAP,
                public_attrs={CKA_WRAP: True},
                private_attrs={CKA_UNWRAP: True},
            )
        else:
            handle, self.value = known_wrapping_key(rs, p11_config)
            self.handles = (0, handle)

    def wrap(self, data: bytes) -> bytes:
        if self.mechanism == CKM_RSA_PKCS:
            if self.public is None:
                self.public = read_rsa_public_key_or_xfail(
                    self.rs, self.handles[0], label="public key to wrap with"
                )
            return self.public.encrypt(data, padding.PKCS1v15())
        if self.value is None:
            pytest.skip("the value of no wrapping key is known: cannot build the input")
        if self.mechanism == CKM_AES_KEY_WRAP_KWP:
            return aes_key_wrap_with_padding(self.value, data)
        return aes_key_wrap(self.value, data)

    def unwrap(self, size: int, key_type: int, value_len: int | None = None) -> int:
        """The answer of the module to ``size`` wrapped bytes; the key is destroyed again."""
        data = bytes(range(0x31, 0x31 + size))
        attrs = {CKA_CLASS: CKO_SECRET_KEY, CKA_KEY_TYPE: key_type, CKA_TOKEN: False}
        attrs |= {CKA_ENCRYPT: True, CKA_DECRYPT: True}
        if value_len is not None:
            attrs[CKA_VALUE_LEN] = value_len
        raw, sh = self.rs.raw, self.rs.sh
        try:
            key = unwrap_key(raw, sh, self.handles[1], self.wrap(data), self.mechanism, attrs)
        except CkrAssertionError as exc:
            return int(exc.rv)
        destroy_quietly(raw, sh, key)
        return int(CKR_OK)

    def destroy(self) -> None:
        for handle in self.handles:
            if handle:
                destroy_quietly(self.rs.raw, self.rs.sh, handle)


@pytest.mark.parametrize(("mechanism", "key_type", "size", "value_len"), CASES)
def test_unwrapped_bytes_that_are_no_key_of_that_type(
    p11_raw_session: Any,
    p11_config: Any,
    mechanism: int,
    key_type: int,
    size: int,
    value_len: int | None,
) -> None:
    """The module refuses a value of a size that the type or CKA_VALUE_LEN does not allow."""
    rs = p11_raw_session
    skip_unless_mechanism_flag(rs, mechanism, CKF_UNWRAP)
    if key_type == CKK_DES and not any(rs.has_mechanism(name) for name in _DES):
        pytest.skip("no DES")
    name = MECHANISM_NAMES[mechanism]
    label = f"C_UnwrapKey({name}) of {size} bytes as a key of type {_TYPES[key_type]}"
    if value_len is not None:
        label += f" with CKA_VALUE_LEN {value_len}"
    wrapping = _Wrapping(rs, p11_config, mechanism)
    try:
        rv = wrapping.unwrap(size, key_type, value_len)
        if rv == CKR_OK:
            fail_as(
                "accepted_invalid",
                kind="metadata",
                label=label,
                operation="C_UnwrapKey",
                mechanism=name,
                expected=CKR_WRAPPED_KEY_LEN_RANGE,
                actual=rv,
                summary=f"{label}: the module made a key from these contradicting sizes",
            )
        classify_refusal(
            rv,
            (CKR_WRAPPED_KEY_LEN_RANGE,),
            label=label,
            operation="C_UnwrapKey",
            mechanism=name,
        )
        judge_valid_start(rs, wrapping.unwrap(_RIGHT_SIZE, CKK_AES), "C_UnwrapKey", mechanism)
    finally:
        wrapping.destroy()
