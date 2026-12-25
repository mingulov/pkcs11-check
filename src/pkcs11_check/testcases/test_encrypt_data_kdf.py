"""Keys derived by encryption of data with DES, Triple-DES, ARIA, Camellia and SEED.

The derived key is the ciphertext of the data under the base key (PKCS #11 v3.2, "Key derivation
by data encryption"), so each published ciphertext is also a known answer for the derivation.
test_aes_kdf.py does the same for AES, test_des_kdf.py for the CBC forms of DES and Triple-DES.
"""

from __future__ import annotations

from typing import Any, NamedTuple

import pytest

from pkcs11_check.raw.pack import mech_string_data
from pkcs11_check.raw.recipes import derive_key, destroy_quietly
from pkcs11_check.raw.types_std import (
    CK_ARIA_CBC_ENCRYPT_DATA_PARAMS,
    CK_CAMELLIA_CBC_ENCRYPT_DATA_PARAMS,
    CK_SEED_CBC_ENCRYPT_DATA_PARAMS,
    CKA_CLASS,
    CKA_DERIVE,
    CKA_EXTRACTABLE,
    CKA_KEY_TYPE,
    CKA_SENSITIVE,
    CKA_TOKEN,
    CKA_VALUE_LEN,
    CKK_ARIA,
    CKK_CAMELLIA,
    CKK_DES,
    CKK_DES3,
    CKK_GENERIC_SECRET,
    CKK_SEED,
    CKM_ARIA_CBC_ENCRYPT_DATA,
    CKM_ARIA_ECB_ENCRYPT_DATA,
    CKM_CAMELLIA_CBC_ENCRYPT_DATA,
    CKM_CAMELLIA_ECB_ENCRYPT_DATA,
    CKM_DES3_ECB_ENCRYPT_DATA,
    CKM_DES_ECB_ENCRYPT_DATA,
    CKM_SEED_CBC_ENCRYPT_DATA,
    CKM_SEED_ECB_ENCRYPT_DATA,
    CKO_SECRET_KEY,
)
from pkcs11_check.testcases._attribute_values import MISSING_ATTRIBUTE
from pkcs11_check.testcases.conftest import (
    assert_correct,
    import_secret_key_negotiated,
    skip_unless_mechanism,
)
from pkcs11_check.testcases.mechanism_vectors import load_vectors
from pkcs11_check.testcases.test_aes_kdf import _check_derived_value, _read_derived_value
from pkcs11_check.testcases.test_mech_derive import _mech_block_cbc_encrypt_data

pytestmark = [pytest.mark.full, pytest.mark.keymgmt, pytest.mark.derive]


class _Case(NamedTuple):
    mechanism: int
    key_type: int
    key: bytes
    data: bytes
    expected: bytes
    iv: bytes = b""
    params: Any = None


def _published(name: str, mechanism: int, key_type: int, params: Any = None) -> _Case:
    """The first ciphertext in the vector file of a cipher."""
    vector = load_vectors(name)[0]
    return _Case(
        mechanism,
        key_type,
        bytes.fromhex(vector["key_hex"]),
        bytes.fromhex(vector["plaintext_hex"]),
        bytes.fromhex(vector["ciphertext_hex"]),
        bytes.fromhex(vector["params"]["iv_hex"]) if params else b"",
        params,
    )


# DES and Triple-DES: keys with odd parity, because a module may refuse others.
_CASES = {
    "DES_ECB_ENCRYPT_DATA": _Case(
        int(CKM_DES_ECB_ENCRYPT_DATA),
        int(CKK_DES),
        bytes.fromhex("133457799bbcdff1"),
        bytes.fromhex("0123456789abcdef00112233445566ff"),
        bytes.fromhex("85e813540f0ab40525a8119f6a393116"),
    ),
    "DES3_ECB_ENCRYPT_DATA": _Case(
        int(CKM_DES3_ECB_ENCRYPT_DATA),
        int(CKK_DES3),
        bytes.fromhex("0123456789abcdeffedcba987654321089abcdef01234567"),
        bytes.fromhex("0123456789abcdef00112233445566ff"),
        bytes.fromhex("691747fd88b6d228910233ad22ecfbce"),
    ),
    "ARIA_ECB_ENCRYPT_DATA": _published(
        "aria_ecb.json", int(CKM_ARIA_ECB_ENCRYPT_DATA), int(CKK_ARIA)
    ),
    "ARIA_CBC_ENCRYPT_DATA": _published(
        "aria_cbc.json",
        int(CKM_ARIA_CBC_ENCRYPT_DATA),
        int(CKK_ARIA),
        CK_ARIA_CBC_ENCRYPT_DATA_PARAMS,
    ),
    "CAMELLIA_ECB_ENCRYPT_DATA": _published(
        "camellia_ecb.json", int(CKM_CAMELLIA_ECB_ENCRYPT_DATA), int(CKK_CAMELLIA)
    ),
    "CAMELLIA_CBC_ENCRYPT_DATA": _published(
        "camellia_cbc.json",
        int(CKM_CAMELLIA_CBC_ENCRYPT_DATA),
        int(CKK_CAMELLIA),
        CK_CAMELLIA_CBC_ENCRYPT_DATA_PARAMS,
    ),
    "SEED_ECB_ENCRYPT_DATA": _published(
        "seed_ecb.json", int(CKM_SEED_ECB_ENCRYPT_DATA), int(CKK_SEED)
    ),
    "SEED_CBC_ENCRYPT_DATA": _published(
        "seed_cbc.json",
        int(CKM_SEED_CBC_ENCRYPT_DATA),
        int(CKK_SEED),
        CK_SEED_CBC_ENCRYPT_DATA_PARAMS,
    ),
}


@pytest.mark.parametrize("name", list(_CASES))
def test_the_derived_key_is_the_ciphertext(p11_raw_session: Any, name: str) -> None:
    """A key as long as the data has the whole ciphertext as its value."""
    rs = p11_raw_session
    skip_unless_mechanism(rs, name)
    case = _CASES[name]
    mechanism, label = f"CKM_{name}", f"CKM_{name}: derived CKA_VALUE"
    if case.params is None:
        param = mech_string_data(case.mechanism, case.data)
    else:
        param = _mech_block_cbc_encrypt_data(
            case.mechanism, case.params, iv=case.iv, data=case.data
        )
    attrs = {CKA_TOKEN: False, CKA_SENSITIVE: False, CKA_EXTRACTABLE: True}
    derived = 0
    base = import_secret_key_negotiated(
        rs, case.key_type, case.key, attrs={**attrs, CKA_DERIVE: True}, purpose=f"{name} base key"
    )
    try:
        derived = derive_key(
            rs.raw,
            rs.sh,
            base,
            case.mechanism,
            attrs={
                **attrs,
                CKA_CLASS: CKO_SECRET_KEY,
                CKA_KEY_TYPE: CKK_GENERIC_SECRET,
                CKA_VALUE_LEN: len(case.data),
            },
            mech_param=param,
        )
        value = _read_derived_value(rs, derived, label=label)
        if value is MISSING_ATTRIBUTE:
            return  # on record
        _check_derived_value(
            value,
            leg="derived",
            label=label,
            mechanism=mechanism,
            expected_length=len(case.data),
        )
        assert_correct(
            actual=value,
            expected=case.expected,
            label=label,
            operation="C_DeriveKey",
            mechanism=mechanism,
        )
    finally:
        if derived:
            destroy_quietly(rs.raw, rs.sh, derived)
        destroy_quietly(rs.raw, rs.sh, base)
