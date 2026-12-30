"""SM4 keys in a module that has the cipher under numbers of its own."""

from __future__ import annotations

from collections.abc import Iterator
from contextlib import contextmanager
from typing import Any

import pytest

from pkcs11_check.raw.recipes import destroy_quietly, read_attributes
from pkcs11_check.raw.rv import CkrAssertionError
from pkcs11_check.raw.types_std import (
    CKA_DECRYPT,
    CKA_ENCRYPT,
    CKA_KEY_TYPE,
    CKA_SENSITIVE,
    CKA_TOKEN,
    CKA_VALUE_LEN,
    CKF,
    CKF_GENERATE,
    CKM,
    CKR_TEMPLATE_INCOMPLETE,
)
from pkcs11_check.testcases._attribute_values import MISSING_ATTRIBUTE, attr_or_record
from pkcs11_check.testcases._key_forms import gen_secret_key
from pkcs11_check.testcases.conftest import (
    AES_KEYGEN_RUNTIME_REJECT_RVS,
    import_secret_key_negotiated,
    require_mechanism_or_skip,
    resolve_mechanism_or_skip,
    xfail_if_known_ckr,
)

_SIZE = 16
_USE = {CKA_ENCRYPT: True, CKA_DECRYPT: True, CKA_TOKEN: False}


def own_mechanism_or_skip(rs: Any, name: str, flag: CKF) -> CKM:
    """The number that the user gave for *name*, if the module offers it for this use."""
    mechanism = resolve_mechanism_or_skip(name)
    require_mechanism_or_skip(rs, name)
    if not rs.has_mechanism_flag(name, flag):
        pytest.skip(f"{mechanism} not supported for this use: no {flag}")
    return mechanism


def _generated(rs: Any) -> int:
    """A key of the module. SM4 has one size of key, so its length may be left out or not."""
    mechanism = own_mechanism_or_skip(rs, "SM4_KEY_GEN", CKF_GENERATE)
    try:
        try:
            return int(gen_secret_key(rs.raw, rs.sh, mechanism, _USE))
        except CkrAssertionError as exc:
            if exc.rv != CKR_TEMPLATE_INCOMPLETE:
                raise
        return int(gen_secret_key(rs.raw, rs.sh, mechanism, {CKA_VALUE_LEN: _SIZE, **_USE}))
    except CkrAssertionError as exc:
        xfail_if_known_ckr(exc, AES_KEYGEN_RUNTIME_REJECT_RVS, f"{mechanism}: no key is made")
        raise


@contextmanager
def sm4_key(rs: Any, value: bytes | None = None) -> Iterator[int]:
    """A key with *value*, or a new one. A key of the module tells the number of its type."""
    key = _generated(rs)
    try:
        if value is not None:
            read = read_attributes(rs.raw, rs.sh, key, [CKA_KEY_TYPE])
            key_type = attr_or_record(
                read, CKA_KEY_TYPE, label="CKA_KEY_TYPE of an SM4 key", inherit_mechanism=False
            )
            if key_type is MISSING_ATTRIBUTE:
                pytest.skip("The number of the key type of SM4 is not known")
            else:
                destroy_quietly(rs.raw, rs.sh, key)
                key = import_secret_key_negotiated(
                    rs, key_type, value, attrs={**_USE, CKA_SENSITIVE: False}, purpose="SM4 key"
                )
        yield key
    finally:
        destroy_quietly(rs.raw, rs.sh, key)
