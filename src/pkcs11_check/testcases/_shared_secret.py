"""Compare a secret in the token with another one, also if the token never tells its value."""

from __future__ import annotations

from typing import Any

from pkcs11_check.testcases._hidden_secret import HiddenSecret, hides_values, look_at
from pkcs11_check.testcases._local_verify import read_value_if_given
from pkcs11_check.testcases.conftest import assert_correct


def shown_secret(rs: Any, key: int, *, label: str) -> bytes | HiddenSecret:
    """The value of ``key``, or what it computes if the token hides the value."""
    if not hides_values():
        value = read_value_if_given(rs, key, label=label, secret=True)
        if value is not None:
            return value
    return look_at(rs, key)


def with_host(found: bytes | HiddenSecret, secret: bytes) -> tuple[bytes, bytes]:
    """What the token showed of a secret, and what it shows if that is ``secret``."""
    if isinstance(found, HiddenSecret):
        return found.output, found.expected(secret)
    return found, secret


def compare_secret(
    rs: Any, key: int, expected: bytes, *, operation: str, mechanism: str, **fields: Any
) -> None:
    """Fail unless ``key`` holds ``expected``, the secret of another implementation."""
    found = shown_secret(rs, key, label=f"{mechanism} secret")
    actual, wanted = with_host(found, expected)
    fields.setdefault("label", f"{mechanism}: secret of {operation} and of another implementation")
    assert_correct(
        actual=actual, expected=wanted, operation=operation, mechanism=mechanism, **fields
    )
