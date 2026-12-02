"""Force-unwrap fakes shared by the provision tests.

Lifetime: PERMANENT (lives with the shared provision force-unwrap fakes helper).
Consumer (approved caller list): the (b) force-unwrap tests in
``tests/test_provision_ec_private_key.py`` +
``tests/test_provision_rsa_private_key.py``.
"""

from __future__ import annotations

from typing import Any

import pytest

import pkcs11_check.testcases._provisioning as _prov
from pkcs11_check.raw.pack import PackedMechanism


class _FakeForceUnwrapStrategy:
    """Always-succeeding wrap strategy returning a canned blob."""

    name = "RSA_AES_KEY_WRAP"
    unwrap_mech = 0x00000250  # CKM_RSA_AES_KEY_WRAP value

    def usable(self, profile: Any) -> bool:
        return True

    def max_target_size(self, ctx: _prov.WrapContext) -> int | None:
        return None  # unbounded

    def wrap(self, ctx: _prov.WrapContext, target: bytes) -> bytes:
        # Return a fake "encrypted" blob
        return b"FAKEBLOB:" + target

    def unwrap_mech_param(self, ctx: _prov.WrapContext) -> PackedMechanism | None:
        return None

    def unwrapping_key_handle(self, ctx: _prov.WrapContext) -> int | None:
        return 555


def install_force_unwrap_fakes(
    monkeypatch: pytest.MonkeyPatch,
) -> tuple[_prov.WrapContext, _FakeForceUnwrapStrategy, list[dict[str, Any]]]:
    """Install the force-unwrap fakes; return (ctx, strategy, unwrap_calls).

    The returned ``unwrap_calls`` list is the live record the installed
    ``fake_unwrap`` appends to (callers assert on it after driving).
    """
    # Build a fake WrapContext and strategy that always succeed
    fake_ctx = _prov.WrapContext(
        rsa_pub_der=b"\x00" * 32,
        rsa_unwrap_handle=555,
        aes_kek_handle=None,
        sym_kek=None,
        aes_bits=256,
        oaep_hash="sha1",
        strategy_name="RSA_AES_KEY_WRAP",
    )
    fake_strategy = _FakeForceUnwrapStrategy()
    unwrap_calls: list[dict[str, Any]] = []

    def fake_unwrap(
        raw: Any,
        sh: int,
        unwrapping_key: int,
        wrapped_key: bytes,
        mechanism: Any,
        attrs: Any = None,
        *,
        mech_param: PackedMechanism | None = None,
    ) -> int:
        unwrap_calls.append(
            {
                "wrapped_key": wrapped_key,
                "mechanism": mechanism,
                "attrs": dict(attrs) if attrs else {},
                "mech_param": mech_param,
            }
        )
        return 200

    monkeypatch.setattr(_prov, "build_wrap_context", lambda rs, cfg: fake_ctx)
    monkeypatch.setattr(_prov, "DEFAULT_STRATEGIES", [fake_strategy])
    monkeypatch.setattr("pkcs11_check.raw.recipes.unwrap_key", fake_unwrap)
    return fake_ctx, fake_strategy, unwrap_calls
