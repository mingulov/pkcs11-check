"""Keys whose value the host knows, so that it can check or build what belongs to them."""

from __future__ import annotations

from typing import Any

import pytest

from pkcs11_check.raw.recipes import read_attributes
from pkcs11_check.raw.rv import CkrAssertionError
from pkcs11_check.raw.types_std import (
    CKA_EXTRACTABLE,
    CKA_SENSITIVE,
    CKA_TOKEN,
    CKA_UNWRAP,
    CKA_VALUE,
    CKA_WRAP,
    CKK_AES,
)
from pkcs11_check.testcases._attribute_values import MISSING_ATTRIBUTE, attr_or_record
from pkcs11_check.testcases._generated_key import generated_instead
from pkcs11_check.testcases._provisioning import provision_secret_key
from pkcs11_check.testcases.conftest import gen_aes_key_or_xfail

KEK_VALUE = bytes(range(32))


def readable_value(rs: Any, handle: int, label: str) -> bytes | None:
    value: bytes | None = attr_or_record(
        read_attributes(rs.raw, rs.sh, handle, [CKA_VALUE]),
        CKA_VALUE,
        label=label,
        reason="not_operational",
        inherit_mechanism=False,
    )
    if value is MISSING_ATTRIBUTE:
        return None
    return value


def given_key(
    rs: Any, p11_config: Any, key_type: int, value: bytes, attrs: dict[Any, Any], label: str
) -> tuple[int, bytes | None] | None:
    """The key with this value, or a generated one if the module refuses to import this type.

    Returns the handle and, if we can know it, the value. None if there is no way to give the
    module a key at all.
    """
    try:
        return provision_secret_key(rs, p11_config, key_type, value, attrs, label=label), value
    except pytest.skip.Exception:
        return None
    except CkrAssertionError as exc:
        readable = {**attrs, CKA_EXTRACTABLE: True, CKA_SENSITIVE: False}
        handle = generated_instead(rs, exc, key_type=key_type, size=len(value), attrs=readable)
        if handle is None:
            raise
    return handle, readable_value(rs, handle, f"{label} CKA_VALUE")


def known_wrapping_key(rs: Any, p11_config: Any) -> tuple[int, bytes | None]:
    """An AES-256 wrapping key and, if we can know it, its value.

    Imported where the module allows that; otherwise generated and read back.
    """
    attrs: dict[Any, Any] = {CKA_TOKEN: False, CKA_WRAP: True, CKA_UNWRAP: True}
    label = "AES-KW wrapping key"
    if (given := given_key(rs, p11_config, CKK_AES, KEK_VALUE, attrs, label)) is not None:
        return given
    handle = gen_aes_key_or_xfail(
        rs,
        256,
        attrs={**attrs, CKA_EXTRACTABLE: True, CKA_SENSITIVE: False},
        purpose=label,
    )
    return handle, readable_value(rs, handle, f"{label} CKA_VALUE")
