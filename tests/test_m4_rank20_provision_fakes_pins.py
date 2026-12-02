"""provision force-unwrap fakes characterization pins (CF 74x2).

Lifetime: PERMANENT regression coverage (N-M4-3: pins are not scaffolding;
they stay alongside the shared provision force-unwrap fakes helper).
Consumer: the provision force-unwrap fakes shared helper (the force-unwrap fake strategy /
context / unwrapper shared by ``tests/test_provision_ec_private_key.py`` /
``tests/test_provision_rsa_private_key.py``) and the suite.

Characterization record (frozen): exactly
``test_provision_ec_private_key.py:[158:232]`` +
``test_provision_rsa_private_key.py:[194:270]``; both IN-PLACE. The span
covers the (a)-test tail asserts plus the (b)-test fake setup; the two
files' fakes are byte-identical (only comments, the (a) assert key, and
the provision import differ). Each pin drives the real (b) test (whose own
payload/template asserts also run) and then exercises the installed fakes:
(a)-tail asserts are cited, not pinned (they assert (a)-locals and cannot
move into a shared helper — see the Phase-B report).
"""

from __future__ import annotations

from typing import Any

import pytest

import pkcs11_check.testcases._provisioning as _prov
from pkcs11_check.raw import recipes
from tests import test_provision_ec_private_key as ec
from tests import test_provision_rsa_private_key as rsa

_CASES = (
    ("ec", "test_force_unwrap_uses_pkcs8_payload_and_strips_ec_params"),
    ("rsa", "test_force_unwrap_uses_pkcs8_payload_and_template"),
)

IDS = [name for _file, name in _CASES]

_MODULES: dict[str, Any] = {"ec": ec, "rsa": rsa}


def _drive(monkeypatch: pytest.MonkeyPatch, case: tuple[str, str]) -> dict[str, Any]:
    file, name = case
    try:
        getattr(_MODULES[file], name)(monkeypatch)
    except (
        pytest.fail.Exception,
        pytest.xfail.Exception,
        pytest.skip.Exception,
    ) as exc:
        pytest.fail(f"regression: {name} raised {type(exc).__name__}: {exc}")
    strategy = _prov.DEFAULT_STRATEGIES[0]
    ctx = _prov.build_wrap_context(object(), object())
    return {"strategy": strategy, "ctx": ctx}


@pytest.mark.parametrize("case", _CASES, ids=IDS)
def test_m4_r20_fake_strategy(monkeypatch: pytest.MonkeyPatch, case: tuple[str, str]) -> None:
    """Each force-unwrap fake strategy always succeeds with the canned blob."""
    strategy = _drive(monkeypatch, case)["strategy"]
    assert strategy.name == "RSA_AES_KEY_WRAP"
    assert strategy.unwrap_mech == 0x00000250
    assert strategy.usable(object()) is True
    assert strategy.max_target_size(object()) is None
    assert strategy.wrap(object(), b"target") == b"FAKEBLOB:target"
    assert strategy.unwrap_mech_param(object()) is None
    assert strategy.unwrapping_key_handle(object()) == 555


@pytest.mark.parametrize("case", _CASES, ids=IDS)
def test_m4_r20_fake_context(monkeypatch: pytest.MonkeyPatch, case: tuple[str, str]) -> None:
    """Each force-unwrap fake context carries the canned RSA/AES material."""
    ctx = _drive(monkeypatch, case)["ctx"]
    assert ctx.rsa_pub_der == b"\x00" * 32
    assert ctx.rsa_unwrap_handle == 555
    assert ctx.aes_kek_handle is None
    assert ctx.sym_kek is None
    assert ctx.aes_bits == 256
    assert ctx.oaep_hash == "sha1"
    assert ctx.strategy_name == "RSA_AES_KEY_WRAP"


@pytest.mark.parametrize("case", _CASES, ids=IDS)
def test_m4_r20_fake_unwrap(monkeypatch: pytest.MonkeyPatch, case: tuple[str, str]) -> None:
    """Each force-unwrap fake unwrapper records its call and returns handle 200."""
    _drive(monkeypatch, case)
    calls: list[dict[str, Any]] = []
    real_installed = recipes.unwrap_key

    def _spy(
        raw: Any,
        sh: int,
        unwrapping_key: int,
        wrapped_key: bytes,
        mechanism: Any,
        attrs: Any = None,
        *,
        mech_param: Any = None,
    ) -> int:
        out = real_installed(
            raw, sh, unwrapping_key, wrapped_key, mechanism, attrs, mech_param=mech_param
        )
        calls.append({"handle": out})
        return out

    handle = _spy(object(), 0, 555, b"blob", 0x250, {1: 2}, mech_param=None)
    assert handle == 200
    assert calls == [{"handle": 200}]
