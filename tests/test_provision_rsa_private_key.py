"""Meta-test: provision_rsa_private_key resolution branches (no real module needed).

Uses monkeypatch to stub recipes and a synthetic RS.  Covers:
  (a) create_available + mode "unwrap"  -> calls import_rsa_private_key_negotiated, no ctx built
  (b) force-unwrap + fake context       -> unwrap_key called, template=CKA_CLASS+CKA_KEY_TYPE+attrs,
                                           payload == rsa_pkcs8_from_crt(...)
  (c) mode "off" + create-absent        -> pytest.skip("...C_CreateObject...")
  (d) build_wrap_context returns None   -> pytest.skip("no wrapping path")

Follows the pattern of tests/test_provision_secret_key.py.
"""

from __future__ import annotations

from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest
from cryptography.hazmat.primitives.asymmetric import rsa as _crypto_rsa

import pkcs11_check.testcases._provisioning as _prov
from pkcs11_check.raw import types_std as ck
from pkcs11_check.raw.key_encoding import rsa_pkcs8_from_crt
from pkcs11_check.raw.pack import PackedMechanism
from pkcs11_check.raw.rv import CkrAssertionError, ckr_name
from pkcs11_check.raw.types_std import (
    CKA_CLASS,
    CKA_DECRYPT,
    CKA_KEY_TYPE,
    CKA_MODULUS,
    CKA_PUBLIC_EXPONENT,
    CKA_SIGN,
    CKA_TOKEN,
    CKK_RSA,
    CKO_PRIVATE_KEY,
    CKR_FUNCTION_FAILED,
    CKR_USER_TYPE_INVALID,
)
from tests._provision_fakes import install_force_unwrap_fakes
from tests._skip_assert import assert_skips

# ---------------------------------------------------------------------------
# RSA-2048 test key (generated once; used across all tests for payload checks)
# ---------------------------------------------------------------------------

_RSA_KEY = _crypto_rsa.generate_private_key(public_exponent=65537, key_size=2048)
_RSA_PRIV_NUMS = _RSA_KEY.private_numbers()
_RSA_PUB_NUMS = _RSA_PRIV_NUMS.public_numbers

_N_INT = _RSA_PUB_NUMS.n
_E_INT = _RSA_PUB_NUMS.e
_D_INT = _RSA_PRIV_NUMS.d
_P_INT = _RSA_PRIV_NUMS.p
_Q_INT = _RSA_PRIV_NUMS.q
_DMP1_INT = _RSA_PRIV_NUMS.dmp1
_DMQ1_INT = _RSA_PRIV_NUMS.dmq1
_IQMP_INT = _RSA_PRIV_NUMS.iqmp


def _int_to_bytes(v: int) -> bytes:
    return v.to_bytes((v.bit_length() + 7) // 8, "big")


RSA_N = _int_to_bytes(_N_INT)
RSA_E = _int_to_bytes(_E_INT)
RSA_D = _int_to_bytes(_D_INT)
RSA_P = _int_to_bytes(_P_INT)
RSA_Q = _int_to_bytes(_Q_INT)
RSA_DMP1 = _int_to_bytes(_DMP1_INT)
RSA_DMQ1 = _int_to_bytes(_DMQ1_INT)
RSA_IQMP = _int_to_bytes(_IQMP_INT)

# Expected PKCS#8 payload for our test key
_EXPECTED_PKCS8 = rsa_pkcs8_from_crt(
    n=RSA_N,
    e=RSA_E,
    d=RSA_D,
    p=RSA_P,
    q=RSA_Q,
    dmp1=RSA_DMP1,
    dmq1=RSA_DMQ1,
    iqmp=RSA_IQMP,
)

# Usage-flag attrs (no CRT components)
_RSA_ATTRS: dict[Any, Any] = {
    CKA_SIGN: True,
    CKA_DECRYPT: True,
    CKA_TOKEN: False,
}

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _make_rs(sh: int, *, has_mech: bool = True) -> Any:
    """Synthetic RS; has_mechanism always returns has_mech."""
    return type(
        "RS",
        (),
        {
            "raw": object(),
            "sh": sh,
            "slot_id": 0,
            "has_mechanism": lambda self, n: has_mech,
        },
    )()


def _reset_cache() -> None:
    _prov._PROFILE_CACHE.clear()
    _prov._WRAP_CONTEXT_CACHE.clear()
    _prov._WRAP_CONTEXT_COMPUTED.clear()


def _make_cfg(key_inject: str, wrap_rsa_bits: int = 2048, wrap_oaep_hash: str = "sha1") -> Any:
    from pkcs11_check.config import P11TestConfig

    return P11TestConfig(
        module=Path("/stub.so"),
        key_inject=key_inject,
        wrap_rsa_bits=wrap_rsa_bits,
        wrap_oaep_hash=wrap_oaep_hash,
    )


# ---------------------------------------------------------------------------
# (a) create_available + mode "unwrap" -> calls import_rsa_private_key_negotiated,
#     no wrap context built
# ---------------------------------------------------------------------------


def test_create_available_calls_negotiated_import(monkeypatch: pytest.MonkeyPatch) -> None:
    """create_available + key_inject=unwrap must call import_rsa_private_key_negotiated."""
    import_called: list[dict[str, Any]] = []
    build_ctx_called: list[Any] = []

    def fake_negotiated(
        rs: Any,
        *,
        n: bytes,
        e: bytes,
        d: bytes,
        p: bytes,
        q: bytes,
        dmp1: bytes,
        dmq1: bytes,
        iqmp: bytes,
        attrs: Any = None,
        purpose: str = "",
    ) -> int:
        import_called.append({"n": n, "attrs": attrs})
        return 101

    def fake_build_ctx(rs: Any, cfg: Any) -> None:
        build_ctx_called.append(True)
        return None

    def fake_ec_import(raw: Any, sh: int, attrs: Any = None, **kwargs: Any) -> int:
        # probe for create_verdict("private") → "create_available"
        return 999

    def fake_destroy(raw: Any, sh: int, handle: int) -> None:
        pass

    monkeypatch.setattr(
        "pkcs11_check.testcases.conftest.import_rsa_private_key_negotiated",
        fake_negotiated,
    )
    monkeypatch.setattr(_prov, "build_wrap_context", fake_build_ctx)
    monkeypatch.setattr("pkcs11_check.raw.recipes.create_object", fake_ec_import)
    monkeypatch.setattr("pkcs11_check.raw.recipes.destroy_quietly", fake_destroy)
    _reset_cache()

    from pkcs11_check.testcases._provisioning import provision_rsa_private_key

    rs = _make_rs(sh=300)
    cfg = _make_cfg("unwrap")
    h = provision_rsa_private_key(
        rs,
        cfg,
        n=RSA_N,
        e=RSA_E,
        d=RSA_D,
        p=RSA_P,
        q=RSA_Q,
        dmp1=RSA_DMP1,
        dmq1=RSA_DMQ1,
        iqmp=RSA_IQMP,
        attrs=_RSA_ATTRS,
        label="t",
    )

    assert h == 101, "must return import_rsa_private_key_negotiated's handle"
    assert len(import_called) == 1, "import_rsa_private_key_negotiated must be called once"
    assert import_called[0]["n"] == RSA_N, "correct modulus forwarded"
    assert not build_ctx_called, "build_wrap_context must NOT be called on create_available path"


# ---------------------------------------------------------------------------
# (b) force-unwrap + fake context/strategy -> unwrap_key called with correct payload
#     and template containing CKA_CLASS=CKO_PRIVATE_KEY + CKA_KEY_TYPE=CKK_RSA,
#     NO CRT component attrs; payload == rsa_pkcs8_from_crt(...)
# ---------------------------------------------------------------------------


def test_force_unwrap_uses_pkcs8_payload_and_template(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """force-unwrap must call unwrap_key with PKCS#8 DER payload and correct template."""
    fake_ctx, fake_strategy, unwrap_calls = install_force_unwrap_fakes(monkeypatch)
    _reset_cache()

    from pkcs11_check.testcases._provisioning import provision_rsa_private_key

    rs = _make_rs(sh=301, has_mech=True)
    cfg = _make_cfg("force-unwrap")
    h = provision_rsa_private_key(
        rs,
        cfg,
        n=RSA_N,
        e=RSA_E,
        d=RSA_D,
        p=RSA_P,
        q=RSA_Q,
        dmp1=RSA_DMP1,
        dmq1=RSA_DMQ1,
        iqmp=RSA_IQMP,
        attrs=_RSA_ATTRS,
        label="t",
    )

    assert h == 200, "must return unwrap_key's handle"
    assert len(unwrap_calls) == 1, "unwrap_key must be called exactly once"

    call = unwrap_calls[0]

    # Payload must be the PKCS#8 DER encoding (embedded in FakeStrategy.wrap output)
    expected_blob = b"FAKEBLOB:" + _EXPECTED_PKCS8
    assert call["wrapped_key"] == expected_blob, (
        "wrapped_key blob must derive from rsa_pkcs8_from_crt output"
    )

    # Template must contain CKA_CLASS=CKO_PRIVATE_KEY and CKA_KEY_TYPE=CKK_RSA
    template = call["attrs"]
    assert CKA_CLASS in template, "CKA_CLASS must be in unwrap template"
    assert template[CKA_CLASS] == CKO_PRIVATE_KEY, (
        f"CKA_CLASS must be CKO_PRIVATE_KEY, got {template[CKA_CLASS]!r}"
    )
    assert CKA_KEY_TYPE in template, "CKA_KEY_TYPE must be in unwrap template"
    assert template[CKA_KEY_TYPE] == CKK_RSA, (
        f"CKA_KEY_TYPE must be CKK_RSA, got {template[CKA_KEY_TYPE]!r}"
    )

    # Template must NOT contain CRT component attrs — only usage flags from attrs
    from pkcs11_check.raw.types_std import (
        CKA_COEFFICIENT,
        CKA_EXPONENT_1,
        CKA_EXPONENT_2,
        CKA_PRIME_1,
        CKA_PRIME_2,
        CKA_PRIVATE_EXPONENT,
    )

    crt_attrs = {
        CKA_MODULUS,
        CKA_PUBLIC_EXPONENT,
        CKA_PRIVATE_EXPONENT,
        CKA_PRIME_1,
        CKA_PRIME_2,
        CKA_EXPONENT_1,
        CKA_EXPONENT_2,
        CKA_COEFFICIENT,
    }
    for attr in crt_attrs:
        assert attr not in template, f"CRT attr {attr!r} must NOT be in unwrap template"

    # Caller's usage flags must be forwarded
    assert template.get(CKA_SIGN) is True, "CKA_SIGN from attrs must be in template"
    assert template.get(CKA_DECRYPT) is True, "CKA_DECRYPT from attrs must be in template"


def test_multiprime_pkcs8_bypasses_create_and_uses_trusted_payload(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A multi-prime key must route exact corpus PKCS#8 through unwrap."""
    trusted_pkcs8 = b"trusted-multiprime-pkcs8"
    wrapped: list[bytes] = []

    fake_ctx = _prov.WrapContext(
        rsa_pub_der=b"pub",
        rsa_unwrap_handle=555,
        aes_kek_handle=None,
        sym_kek=None,
        aes_bits=256,
        oaep_hash="sha1",
        strategy_name="RSA_AES_KEY_WRAP",
    )

    class FakeStrategy:
        name = "RSA_AES_KEY_WRAP"
        unwrap_mech = 0x00000250

        def usable(self, profile: Any) -> bool:
            return True

        def max_target_size(self, ctx: _prov.WrapContext) -> int | None:
            return None

        def wrap(self, ctx: _prov.WrapContext, target: bytes) -> bytes:
            wrapped.append(target)
            return b"wrapped"

        def unwrap_mech_param(self, ctx: _prov.WrapContext) -> None:
            return None

        def unwrapping_key_handle(self, ctx: _prov.WrapContext) -> int | None:
            return 555

    monkeypatch.setattr(_prov, "profile_for", lambda rs: pytest.fail("create must be bypassed"))
    monkeypatch.setattr(_prov, "build_wrap_context", lambda rs, cfg: fake_ctx)
    monkeypatch.setattr(_prov, "DEFAULT_STRATEGIES", [FakeStrategy()])
    monkeypatch.setattr(
        "pkcs11_check.raw.key_encoding.rsa_pkcs8_from_crt",
        lambda **kwargs: pytest.fail("CRT encoder must be bypassed"),
    )
    monkeypatch.setattr("pkcs11_check.raw.recipes.unwrap_key", lambda *args, **kwargs: 202)

    # Deliberately make n differ from p*q: the CRT fields are incomplete for a
    # multi-prime key, while the supplied PKCS#8 contains the complete key.
    multiprime_n = (int.from_bytes(RSA_N, "big") + 1).to_bytes(len(RSA_N), "big")
    h = _prov.provision_rsa_private_key(
        _make_rs(sh=306),
        _make_cfg("unwrap"),
        n=multiprime_n,
        e=RSA_E,
        d=RSA_D,
        p=RSA_P,
        q=RSA_Q,
        dmp1=RSA_DMP1,
        dmq1=RSA_DMQ1,
        iqmp=RSA_IQMP,
        pkcs8=trusted_pkcs8,
        attrs=_RSA_ATTRS,
        label="multiprime",
    )

    assert h == 202
    assert wrapped == [trusted_pkcs8]


@pytest.mark.parametrize("two_primes", [True, False])
@pytest.mark.parametrize(
    ("code", "wanted"),
    [(ck.CKR_WRAPPED_KEY_INVALID, pytest.skip.Exception), (ck.CKR_DEVICE_ERROR, None)],
)
def test_a_key_with_three_primes_may_be_refused(
    monkeypatch: pytest.MonkeyPatch, two_primes: bool, code: int, wanted: type[BaseException] | None
) -> None:
    """PKCS#11 has no attribute for a third prime, and 6.7 wraps what the object has."""
    strategy: Any = SimpleNamespace(
        name="RSA_AES_KEY_WRAP",
        unwrap_mech=0x250,
        max_target_size=lambda _ctx: None,
        unwrapping_key_handle=lambda _ctx: 555,
        unwrap_mech_param=lambda _ctx: None,
        wrap=lambda _ctx, _target: b"wrapped",
    )
    ctx = SimpleNamespace(strategy_name=strategy.name)
    monkeypatch.setattr(_prov, "wrap_context_for", lambda *_args: ctx)
    monkeypatch.setattr(_prov, "DEFAULT_STRATEGIES", [strategy])

    def refuse(*_args: Any, **_given: Any) -> int:
        raise CkrAssertionError("refused", int(code))

    monkeypatch.setattr("pkcs11_check.raw.recipes.unwrap_key", refuse)
    numbers = dict(e=RSA_E, d=RSA_D, p=RSA_P, q=RSA_Q)
    numbers |= dict(dmp1=RSA_DMP1, dmq1=RSA_DMQ1, iqmp=RSA_IQMP)
    n = RSA_N if two_primes else (int.from_bytes(RSA_N, "big") + 1).to_bytes(len(RSA_N), "big")
    given: dict[str, Any] = {"n": n, **numbers, "pkcs8": b"pkcs8", "attrs": {}, "label": "key"}
    raised = CkrAssertionError if two_primes else wanted or pytest.xfail.Exception
    with pytest.raises(raised) as caught:
        _prov.provision_rsa_private_key(_make_rs(sh=306), _make_cfg("force-unwrap"), **given)
    assert type(caught.value) is raised
    if not two_primes:
        assert ckr_name(code) in str(caught.value)


def test_multiprime_pkcs8_no_path_skips_and_records_event(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Missing configured multiprime injection path is a visible setup skip."""
    monkeypatch.setattr(_prov, "profile_for", lambda rs: pytest.fail("create must be bypassed"))
    monkeypatch.setattr(_prov, "build_wrap_context", lambda rs, cfg: None)
    monkeypatch.setattr(_prov, "external_provision", lambda *args, **kwargs: None)
    monkeypatch.setattr(
        "pkcs11_check.raw.key_encoding.rsa_pkcs8_from_crt",
        lambda **kwargs: pytest.fail("CRT encoder must be bypassed"),
    )
    _prov.clear_provisioning_events()

    multiprime_n = (int.from_bytes(RSA_N, "big") + 1).to_bytes(len(RSA_N), "big")
    assert_skips(
        _prov.provision_rsa_private_key,
        _make_rs(sh=307),
        _make_cfg("unwrap"),
        n=multiprime_n,
        e=RSA_E,
        d=RSA_D,
        p=RSA_P,
        q=RSA_Q,
        dmp1=RSA_DMP1,
        dmq1=RSA_DMQ1,
        iqmp=RSA_IQMP,
        pkcs8=b"trusted-multiprime-pkcs8",
        attrs=_RSA_ATTRS,
        label="multiprime",
        match="no wrapping path",
    )

    assert _prov.get_provisioning_events()[-1].method == "skipped_no_path"


def test_multiprime_off_skips_with_honest_reason_not_missing_create(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Multi-prime + key_inject=off must skip naming the material limit.

    Never a missing C_CreateObject: create is deliberately never probed for
    multi-prime keys (issue #27).
    """
    monkeypatch.setattr(_prov, "profile_for", lambda rs: pytest.fail("create must be bypassed"))
    monkeypatch.setattr(_prov, "external_provision", lambda *args, **kwargs: None)
    monkeypatch.setattr(
        "pkcs11_check.raw.key_encoding.rsa_pkcs8_from_crt",
        lambda **kwargs: pytest.fail("CRT encoder must be bypassed"),
    )
    _reset_cache()
    _prov.clear_provisioning_events()

    multiprime_n = (int.from_bytes(RSA_N, "big") + 1).to_bytes(len(RSA_N), "big")
    skipped = assert_skips(
        _prov.provision_rsa_private_key,
        _make_rs(sh=309),
        _make_cfg("off"),
        n=multiprime_n,
        e=RSA_E,
        d=RSA_D,
        p=RSA_P,
        q=RSA_Q,
        dmp1=RSA_DMP1,
        dmq1=RSA_DMQ1,
        iqmp=RSA_IQMP,
        pkcs8=b"trusted-multiprime-pkcs8",
        attrs=_RSA_ATTRS,
        label="multiprime",
        match="multi-prime",
    )
    assert "does not implement C_CreateObject" not in str(skipped)
    assert _prov.get_provisioning_events()[-1].method == "skipped_no_path"


def test_two_prime_ignores_optional_pkcs8_and_keeps_crt_encoding(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """An optional PKCS#8 value does not change ordinary two-prime routing."""
    wrapped: list[bytes] = []
    fake_ctx = _prov.WrapContext(
        rsa_pub_der=b"pub",
        rsa_unwrap_handle=555,
        aes_kek_handle=None,
        sym_kek=None,
        aes_bits=256,
        oaep_hash="sha1",
        strategy_name="RSA_AES_KEY_WRAP",
    )

    class FakeStrategy:
        name = "RSA_AES_KEY_WRAP"
        unwrap_mech = 0x00000250

        def usable(self, profile: Any) -> bool:
            return True

        def max_target_size(self, ctx: _prov.WrapContext) -> int | None:
            return None

        def wrap(self, ctx: _prov.WrapContext, target: bytes) -> bytes:
            wrapped.append(target)
            return b"wrapped"

        def unwrap_mech_param(self, ctx: _prov.WrapContext) -> None:
            return None

        def unwrapping_key_handle(self, ctx: _prov.WrapContext) -> int | None:
            return 555

    monkeypatch.setattr(_prov, "build_wrap_context", lambda rs, cfg: fake_ctx)
    monkeypatch.setattr(_prov, "DEFAULT_STRATEGIES", [FakeStrategy()])
    monkeypatch.setattr("pkcs11_check.raw.recipes.unwrap_key", lambda *args, **kwargs: 203)

    h = _prov.provision_rsa_private_key(
        _make_rs(sh=308),
        _make_cfg("force-unwrap"),
        n=RSA_N,
        e=RSA_E,
        d=RSA_D,
        p=RSA_P,
        q=RSA_Q,
        dmp1=RSA_DMP1,
        dmq1=RSA_DMQ1,
        iqmp=RSA_IQMP,
        pkcs8=b"must-not-be-used",
        attrs=_RSA_ATTRS,
        label="two-prime",
    )

    assert h == 203
    assert wrapped == [_EXPECTED_PKCS8]


# ---------------------------------------------------------------------------
# (e) create_available + negotiated-import RAISES -> exception propagates, no unwrap
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("failure_rv", "outcome", "tries_unwrap"),
    [
        (CKR_FUNCTION_FAILED, CkrAssertionError, False),
        # The user who is logged in may not create such keys. That is a policy, so another way
        # is tried, and there is none here.
        (CKR_USER_TYPE_INVALID, pytest.skip.Exception, True),
    ],
)
def test_only_a_policy_against_the_import_leads_to_an_unwrap(
    monkeypatch: pytest.MonkeyPatch,
    failure_rv: int,
    outcome: type[BaseException],
    tries_unwrap: bool,
) -> None:
    """A failed import of a class that the module takes is the result, not a reason to unwrap."""
    build_ctx_called: list[Any] = []

    def fake_negotiated_raises(
        rs: Any,
        *,
        n: bytes,
        e: bytes,
        d: bytes,
        p: bytes,
        q: bytes,
        dmp1: bytes,
        dmq1: bytes,
        iqmp: bytes,
        attrs: Any = None,
        purpose: str = "",
    ) -> int:
        raise CkrAssertionError("create import failed", failure_rv)

    def fake_build_ctx(rs: Any, cfg: Any) -> None:
        build_ctx_called.append(True)
        return None

    def fake_ec_import(raw: Any, sh: int, attrs: Any = None, **kwargs: Any) -> int:
        # probe for create_verdict("private") → "create_available"
        return 999

    def fake_destroy(raw: Any, sh: int, handle: int) -> None:
        pass

    monkeypatch.setattr(
        "pkcs11_check.testcases.conftest.import_rsa_private_key_negotiated",
        fake_negotiated_raises,
    )
    monkeypatch.setattr(_prov, "build_wrap_context", fake_build_ctx)
    monkeypatch.setattr("pkcs11_check.raw.recipes.create_object", fake_ec_import)
    monkeypatch.setattr("pkcs11_check.raw.recipes.destroy_quietly", fake_destroy)
    _reset_cache()

    from pkcs11_check.testcases._provisioning import provision_rsa_private_key

    rs = _make_rs(sh=304)
    cfg = _make_cfg("unwrap")
    with pytest.raises(outcome, match="create import failed|CKR_USER_TYPE_INVALID"):
        provision_rsa_private_key(
            rs,
            cfg,
            n=RSA_N,
            e=RSA_E,
            d=RSA_D,
            p=RSA_P,
            q=RSA_Q,
            dmp1=RSA_DMP1,
            dmq1=RSA_DMQ1,
            iqmp=RSA_IQMP,
            attrs=_RSA_ATTRS,
            label="t",
        )

    assert bool(build_ctx_called) is tries_unwrap


# ---------------------------------------------------------------------------
# (f) force-unwrap -> import_rsa_private_key_negotiated is NEVER called
# ---------------------------------------------------------------------------


def test_force_unwrap_does_not_call_create(monkeypatch: pytest.MonkeyPatch) -> None:
    """force-unwrap must NOT call import_rsa_private_key_negotiated."""
    negotiated_called: list[Any] = []

    def fake_negotiated_not_called(rs: Any, **kwargs: Any) -> int:
        negotiated_called.append(True)
        return 0

    fake_ctx = _prov.WrapContext(
        rsa_pub_der=b"\x00" * 32,
        rsa_unwrap_handle=555,
        aes_kek_handle=None,
        sym_kek=None,
        aes_bits=256,
        oaep_hash="sha1",
        strategy_name="RSA_AES_KEY_WRAP",
    )

    class FakeStrategy:
        name = "RSA_AES_KEY_WRAP"
        unwrap_mech = 0x00000250

        def usable(self, profile: Any) -> bool:
            return True

        def max_target_size(self, ctx: _prov.WrapContext) -> int | None:
            return None

        def wrap(self, ctx: _prov.WrapContext, target: bytes) -> bytes:
            return b"FAKEBLOB:" + target

        def unwrap_mech_param(self, ctx: _prov.WrapContext) -> PackedMechanism | None:
            return None

        def unwrapping_key_handle(self, ctx: _prov.WrapContext) -> int | None:
            return 555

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
        return 201

    monkeypatch.setattr(
        "pkcs11_check.testcases.conftest.import_rsa_private_key_negotiated",
        fake_negotiated_not_called,
    )
    monkeypatch.setattr(_prov, "build_wrap_context", lambda rs, cfg: fake_ctx)
    monkeypatch.setattr(_prov, "DEFAULT_STRATEGIES", [FakeStrategy()])
    monkeypatch.setattr("pkcs11_check.raw.recipes.unwrap_key", fake_unwrap)
    _reset_cache()

    from pkcs11_check.testcases._provisioning import provision_rsa_private_key

    rs = _make_rs(sh=305, has_mech=True)
    cfg = _make_cfg("force-unwrap")
    h = provision_rsa_private_key(
        rs,
        cfg,
        n=RSA_N,
        e=RSA_E,
        d=RSA_D,
        p=RSA_P,
        q=RSA_Q,
        dmp1=RSA_DMP1,
        dmq1=RSA_DMQ1,
        iqmp=RSA_IQMP,
        attrs=_RSA_ATTRS,
        label="t",
    )

    assert h == 201, "must return unwrap_key's handle"
    assert not negotiated_called, (
        "import_rsa_private_key_negotiated must NOT be called in force-unwrap mode"
    )


# ---------------------------------------------------------------------------
# (c) mode "off" + create-absent -> pytest.skip("...C_CreateObject...")
# ---------------------------------------------------------------------------


def test_off_create_absent_skips(monkeypatch: pytest.MonkeyPatch) -> None:
    """mode=off + create_absent must skip with C_CreateObject message."""
    from pkcs11_check.raw.rv import CkrAssertionError
    from pkcs11_check.raw.types_std import CKR_FUNCTION_NOT_SUPPORTED

    def fake_ec_import(raw: Any, sh: int, attrs: Any = None, **kwargs: Any) -> int:
        raise CkrAssertionError("not supported", CKR_FUNCTION_NOT_SUPPORTED)

    def fake_destroy(raw: Any, sh: int, handle: int) -> None:
        pass

    monkeypatch.setattr("pkcs11_check.raw.recipes.create_object", fake_ec_import)
    monkeypatch.setattr("pkcs11_check.raw.recipes.destroy_quietly", fake_destroy)
    _reset_cache()

    from pkcs11_check.testcases._provisioning import provision_rsa_private_key

    rs = _make_rs(sh=302)
    cfg = _make_cfg("off")
    skipped = assert_skips(
        provision_rsa_private_key,
        rs,
        cfg,
        n=RSA_N,
        e=RSA_E,
        d=RSA_D,
        p=RSA_P,
        q=RSA_Q,
        dmp1=RSA_DMP1,
        dmq1=RSA_DMQ1,
        iqmp=RSA_IQMP,
        attrs=_RSA_ATTRS,
        label="t",
    )

    assert "C_CreateObject" in str(skipped)


# ---------------------------------------------------------------------------
# (d) build_wrap_context returns None -> pytest.skip("no wrapping path")
# ---------------------------------------------------------------------------


def test_no_wrap_ctx_skips(monkeypatch: pytest.MonkeyPatch) -> None:
    """build_wrap_context returning None must skip with 'no wrapping path'."""
    monkeypatch.setattr(_prov, "build_wrap_context", lambda rs, cfg: None)
    _reset_cache()

    from pkcs11_check.testcases._provisioning import provision_rsa_private_key

    rs = _make_rs(sh=303, has_mech=True)
    cfg = _make_cfg("force-unwrap")
    skipped = assert_skips(
        provision_rsa_private_key,
        rs,
        cfg,
        n=RSA_N,
        e=RSA_E,
        d=RSA_D,
        p=RSA_P,
        q=RSA_Q,
        dmp1=RSA_DMP1,
        dmq1=RSA_DMQ1,
        iqmp=RSA_IQMP,
        attrs=_RSA_ATTRS,
        label="t",
    )

    assert "no wrapping path" in str(skipped)


# ---------------------------------------------------------------------------
# (e2) force-unwrap + no wrap path + external CONFIGURED -> returns external handle
# (f2) force-unwrap + no wrap path + external NOT configured -> skip + skipped_no_path
# ---------------------------------------------------------------------------


def _make_cfg_external(
    key_inject: str,
    *,
    allow_external: bool,
    external_cmd: str | None = "fake-cmd {keyfile} {label}",
) -> Any:
    from pathlib import Path

    from pkcs11_check.config import P11TestConfig

    return P11TestConfig(
        module=Path("/stub.so"),
        key_inject=key_inject,
        wrap_rsa_bits=2048,
        wrap_oaep_hash="sha1",
        allow_external_provision=allow_external,
        external_provision_cmd=external_cmd if allow_external else None,
    )


def test_force_unwrap_no_ctx_external_configured_returns_handle(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """(e2) force-unwrap + no wrap path + external configured -> external handle returned."""
    external_handle = 5000

    def fake_external_provision(
        rs: Any,
        cfg: Any,
        *,
        material: bytes,
        label: str,
        key_type: Any,
        obj_class: str,
        **_more: Any,
    ) -> int:
        from pkcs11_check.testcases._provisioning import record_provisioning_event

        record_provisioning_event(obj_class, "ran_via_external")
        return external_handle

    monkeypatch.setattr(_prov, "build_wrap_context", lambda rs, cfg: None)
    monkeypatch.setattr(_prov, "external_provision", fake_external_provision)
    _reset_cache()

    from pkcs11_check.testcases._provisioning import (
        clear_provisioning_events,
        get_provisioning_events,
        provision_rsa_private_key,
    )

    clear_provisioning_events()
    rs = _make_rs(sh=400, has_mech=True)
    cfg = _make_cfg_external("force-unwrap", allow_external=True)
    h = provision_rsa_private_key(
        rs,
        cfg,
        n=RSA_N,
        e=RSA_E,
        d=RSA_D,
        p=RSA_P,
        q=RSA_Q,
        dmp1=RSA_DMP1,
        dmq1=RSA_DMQ1,
        iqmp=RSA_IQMP,
        attrs=_RSA_ATTRS,
        label="t-e2",
    )

    assert h == external_handle, "must return the external provision handle"
    events = get_provisioning_events()
    assert not any(e.method == "skipped_no_path" for e in events), (
        "skipped_no_path must NOT be recorded when external succeeds"
    )


def test_force_unwrap_no_ctx_external_not_configured_skips(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """(f2) force-unwrap + no wrap path + external not configured -> pytest.skip."""

    def fake_external_provision(
        rs: Any,
        cfg: Any,
        *,
        material: bytes,
        label: str,
        key_type: Any,
        obj_class: str,
        **_more: Any,
    ) -> None:
        return None  # external returns None (not configured)

    monkeypatch.setattr(_prov, "build_wrap_context", lambda rs, cfg: None)
    monkeypatch.setattr(_prov, "external_provision", fake_external_provision)
    _reset_cache()

    from pkcs11_check.testcases._provisioning import (
        clear_provisioning_events,
        get_provisioning_events,
        provision_rsa_private_key,
    )

    clear_provisioning_events()
    rs = _make_rs(sh=401, has_mech=True)
    cfg = _make_cfg_external("force-unwrap", allow_external=False)
    skipped = assert_skips(
        provision_rsa_private_key,
        rs,
        cfg,
        n=RSA_N,
        e=RSA_E,
        d=RSA_D,
        p=RSA_P,
        q=RSA_Q,
        dmp1=RSA_DMP1,
        dmq1=RSA_DMQ1,
        iqmp=RSA_IQMP,
        attrs=_RSA_ATTRS,
        label="t-f2",
    )

    assert "no wrapping path" in str(skipped), "skip message must mention 'no wrapping path'"
    events = get_provisioning_events()
    assert any(e.method == "skipped_no_path" for e in events), (
        "skipped_no_path must be recorded when external also fails"
    )
