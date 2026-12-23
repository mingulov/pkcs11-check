"""Public session without pin: a correct and a wrong fake module."""

from __future__ import annotations

from types import SimpleNamespace
from typing import Any

import pytest
from pydantic import SecretStr

from pkcs11_check.raw.rv import CkrAssertionError
from pkcs11_check.raw.types_std import (
    CKR_TOKEN_WRITE_PROTECTED,
)
from pkcs11_check.testcases.security import test_public_session_private_creation as public
from tests._skip_assert import assert_skips


def _refused(rv: int, operation: str) -> CkrAssertionError:
    return CkrAssertionError(f"{operation} refused", int(rv), operation)


# --- public-session creation: no PIN means no public session to compare with ---

_PUBLIC_TESTS = [
    "test_public_cannot_unwrap_private_object",
    "test_public_cannot_derive_private_ecdh_key",
    "test_public_cannot_derive_private_hkdf_key",
    "test_public_cannot_copy_to_private_object",
]


@pytest.mark.parametrize("name", _PUBLIC_TESTS)
def test_public_creation_without_pin_skips_before_any_setup(name: str) -> None:
    # A token without a PIN may refuse every token object: nothing is asked of it.
    rs = SimpleNamespace(raw=object(), sh=1, has_mechanism=lambda _n: True)
    method = getattr(public.TestPublicSessionPrivateCreation(), name)
    assert_skips(method, rs, SimpleNamespace(pin=None), match="No PIN configured")


def test_public_creation_with_pin_keeps_a_refused_setup(monkeypatch: pytest.MonkeyPatch) -> None:
    def refuse(*_a: Any, **_k: Any) -> int:
        raise _refused(CKR_TOKEN_WRITE_PROTECTED, "C_GenerateKey")

    monkeypatch.setattr(public, "gen_aes_key_or_xfail", refuse)
    monkeypatch.setattr(public, "_cleanup_label", lambda *_a: None)
    rs = SimpleNamespace(raw=object(), sh=1, has_mechanism=lambda _n: True)
    config = SimpleNamespace(pin=SecretStr("1234"))
    with pytest.raises(CkrAssertionError):
        public.TestPublicSessionPrivateCreation().test_public_cannot_unwrap_private_object(
            rs, config
        )
