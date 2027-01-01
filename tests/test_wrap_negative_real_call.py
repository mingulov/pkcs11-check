"""A negative wrap test judges the wrap itself, not only the length query."""

from __future__ import annotations

from types import SimpleNamespace
from typing import Any

import pytest

from pkcs11_check import classification as C  # noqa: N812
from pkcs11_check.raw.types_std import (
    CKM_AES_CBC,
    CKR_KEY_FUNCTION_NOT_PERMITTED,
    CKR_MECHANISM_INVALID,
    CKR_MECHANISM_PARAM_INVALID,
    CKR_OK,
    CKR_TEMPLATE_INCONSISTENT,
    CKR_WRAPPING_KEY_TYPE_INCONSISTENT,
)
from pkcs11_check.testcases import test_mech_negative as neg
from pkcs11_check.testcases import test_remaining_gaps as gaps
from pkcs11_check.testcases import test_session_edge_cases as edge
from tests._replaced_read import replace_read


class _Raw:
    """``query`` answers the length query, ``real`` the call with a buffer."""

    def __init__(self, query: int, real: int, first_wrap_ok: bool = False) -> None:
        self.query, self.real = int(query), int(real)
        self.free = 1 if first_wrap_ok else 0  # the matching-template control
        self.real_calls = 0

    def C_GenerateKey(self, _sh: int, _m: Any, _t: Any, _c: int, handle: Any) -> int:  # noqa: N802
        handle._obj.value = 900
        return int(CKR_OK)

    def C_WrapKey(self, _sh: int, _m: Any, _w: int, _t: int, out: Any, n: Any) -> int:  # noqa: N802
        if self.free:
            self.free -= 1
            n._obj.value = 24
            return int(CKR_OK)
        if out is None:
            n._obj.value = 24
            return self.query
        self.real_calls += 1
        assert n._obj.value >= 24 and len(out) >= n._obj.value
        return self.real


class _Session(SimpleNamespace):
    def has_mechanism(self, _name: str) -> bool:
        return True


_ENTRY = SimpleNamespace(
    mech_id=CKM_AES_CBC,
    mech_name="CKM_AES_CBC",
    config=SimpleNamespace(
        param_required=True,
        keygen_recipe=SimpleNamespace(style="symmetric"),
        param_recipe=SimpleNamespace(style="iv"),
    ),
)

_SITES = {
    "wrong-key-type": (
        lambda rs: neg.TestWrongKeyType().test_registry_wrap_wrong_key_type(rs, _ENTRY),
        CKR_WRAPPING_KEY_TYPE_INCONSISTENT,
    ),
    "missing-param": (
        lambda rs: neg.TestBadParameters().test_registry_wrap_missing_required_param(rs, _ENTRY),
        CKR_MECHANISM_PARAM_INVALID,
    ),
    "malformed-param": (
        lambda rs: neg.TestBadParameters().test_registry_wrap_malformed_required_param(rs, _ENTRY),
        CKR_MECHANISM_PARAM_INVALID,
    ),
    "registry-without-flag": (
        lambda rs: neg.TestMissingPermission().test_registry_wrap_without_flag(rs, _ENTRY),
        CKR_KEY_FUNCTION_NOT_PERMITTED,
    ),
    "without-flag": (
        lambda rs: neg.TestMissingPermission().test_wrap_without_flag(rs),
        CKR_KEY_FUNCTION_NOT_PERMITTED,
    ),
    "wrap-template": (
        lambda rs: (
            gaps.TestTemplateConstraintAttributes().test_wrap_template_enforces_target_attributes(
                rs
            )
        ),
        CKR_TEMPLATE_INCONSISTENT,
    ),
    "not-a-wrap-mechanism": (
        lambda rs: (
            edge.TestSessionEdgeRegressions().test_wrap_unsupported_mechanism_returns_proper_ckr(rs)
        ),
        CKR_MECHANISM_INVALID,
    ),
}


@pytest.fixture(autouse=True)
def _setup_keys(monkeypatch: pytest.MonkeyPatch) -> None:
    for module in (neg, gaps, edge):
        monkeypatch.setattr(module, "destroy_quietly", lambda *_a, **_k: None, raising=False)
        monkeypatch.setattr(module, "gen_aes_key_or_xfail", lambda *_a, **_k: 901, raising=False)
    monkeypatch.setattr(neg, "gen_symmetric_key", lambda *_a, **_k: 902)
    monkeypatch.setattr(neg, "_import_wrong_secret_key_or_xfail", lambda *_a, **_k: 903)
    monkeypatch.setattr(neg, "_gen_claimed_false_secret_key", lambda *_a, **_k: 904)
    monkeypatch.setattr(neg, "_claim_false_or_xfail", lambda *_a, **_k: None)
    monkeypatch.setattr(neg, "make_mech_param_or_skip", lambda _e, **_k: None)
    replace_read(monkeypatch, gaps, lambda *_a, **_k: {})


def _outcome(site: str, raw: _Raw) -> str:
    C.clear()
    raw.free = 1 if site == "wrap-template" else 0
    try:
        _SITES[site][0](_Session(raw=raw, sh=1))
    except pytest.xfail.Exception:
        return "xfail"
    except pytest.fail.Exception:
        return "fail"
    return "pass"


@pytest.mark.parametrize("site", _SITES)
def test_a_refusal_of_the_real_wrap_counts_like_one_at_the_length_query(site: str) -> None:
    code = _SITES[site][1]
    at_once = _outcome(site, _Raw(code, code))
    later = _Raw(CKR_OK, code)

    assert _outcome(site, later) == at_once
    assert at_once != "fail"
    assert later.real_calls == (2 if site == "wrap-template" else 1)  # two targets there


@pytest.mark.parametrize("site", _SITES)
def test_a_wrap_that_really_happens_fails(site: str) -> None:
    assert _outcome(site, _Raw(CKR_OK, CKR_OK)) == "fail"
