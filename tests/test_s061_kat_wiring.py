"""Collection routes the KAT body to one-way selection (S61 wiring).

End to end through ``pytest_generate_tests``: with a sign-only HMAC next
to a two-way anchor, the KAT collects both while the round trip collects
only the anchor -- in either collection order and on warm-cache repeats.
Sign-only PSS stays out of both. Lands with the plugin.py wiring hunk.
"""

from __future__ import annotations

from inspect import signature
from pathlib import Path
from types import SimpleNamespace
from typing import Any
from unittest.mock import Mock

import pytest

from pkcs11_check import plugin
from pkcs11_check.raw import types_std as ck
from pkcs11_check.testcases import test_mech_sign as sign
from pkcs11_check.testcases.mechanism_catalog import MechanismCatalog

_SIGN = int(ck.CKF_SIGN)
_VERIFY = int(ck.CKF_VERIFY)
_KAT = sign.TestMechSignKAT.test_kat_vector
_ROUND = sign.TestMechSignRoundtrip.test_roundtrip


def _collected(config: Any, body: Any) -> list[str]:
    meta = SimpleNamespace(
        config=config,
        fixturenames=list(signature(body).parameters),
        function=body,
        definition=SimpleNamespace(path=Path(sign.__file__)),
        parametrize=Mock(),
    )
    plugin.pytest_generate_tests(meta)
    meta.parametrize.assert_called_once()
    return list(meta.parametrize.call_args.kwargs["ids"])


@pytest.mark.parametrize(
    ("target", "flags", "kat", "roundtrip", "reversed"),
    [
        pytest.param("SHA256_HMAC", _SIGN, True, False, False, id="sign-only"),
        pytest.param("SHA256_HMAC", _SIGN, True, False, True, id="sign-only-reverse"),
        pytest.param("SHA256_HMAC", _SIGN | _VERIFY, True, True, False, id="both"),
        pytest.param("CAST5_MAC", _SIGN, True, False, False, id="cast5-mac-sign-only"),
        pytest.param(
            "CAST5_MAC_GENERAL", _SIGN, True, False, False, id="cast5-mac-general-sign-only"
        ),
        pytest.param("SHA256_HMAC", _VERIFY, False, False, False, id="verify-only"),
        pytest.param("SHA256_HMAC", 0, False, False, False, id="no-flags"),
        pytest.param("SHA256_RSA_PKCS_PSS", _SIGN, False, False, False, id="pss-sign-only"),
        pytest.param("SHA256_RSA_PKCS_PSS", _SIGN | _VERIFY, True, True, False, id="pss-both"),
    ],
)
def test_collection_routes_kat_body_one_way(
    monkeypatch: pytest.MonkeyPatch,
    target: str,
    flags: int,
    kat: bool,
    roundtrip: bool,
    reversed: bool,
) -> None:
    anchor = "SHA384_HMAC"
    info = {target: {"flags": flags}, anchor: {"flags": _SIGN | _VERIFY}}
    catalog = MechanismCatalog.from_manifest(SimpleNamespace(mechanism_info=info))
    monkeypatch.setattr(plugin, "_ensure_mechanism_catalog", lambda _: catalog)
    config = SimpleNamespace(stash={})
    ordered = (_ROUND, _KAT) if reversed else (_KAT, _ROUND)
    seen = {body: _collected(config, body) for body in ordered}
    for body in ordered:
        assert _collected(config, body) == seen[body], "warm cache changed selection"
        assert seen[body].count(anchor) == 1
    assert seen[_ROUND].count(target) == int(roundtrip), "round trip over/under-collected"
    assert seen[_KAT].count(target) == int(kat), "KAT over/under-collected"


@pytest.mark.parametrize(
    ("known", "says"), [(True, "none of the mechanisms"), (False, "not known")]
)
def test_the_skip_says_whether_the_mechanisms_are_known(
    monkeypatch: pytest.MonkeyPatch, known: bool, says: str
) -> None:
    catalog = MechanismCatalog({}) if known else None
    monkeypatch.setattr(plugin, "_ensure_mechanism_catalog", lambda _config: catalog)
    meta = SimpleNamespace(
        config=SimpleNamespace(stash={}),
        fixturenames=["mech_digest_entry"],
        function=None,
        definition=SimpleNamespace(path=Path(sign.__file__)),
        parametrize=Mock(),
    )
    monkeypatch.setattr(plugin, "_selected_entries_for_scenario", lambda *_a: [])
    plugin.pytest_generate_tests(meta)
    (entry,) = meta.parametrize.call_args.args[1]
    assert says in entry.marks[0].args[0]
    assert meta.parametrize.call_args.kwargs["ids"] == ["no_catalog"]  # a test keeps its name
