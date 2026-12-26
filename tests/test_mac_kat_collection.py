"""One-way MAC answers select for the KAT body; round trips keep both flags.

An advertised ``CKF_SIGN`` without ``CKF_VERIFY`` is enough to attempt the
bundled HMAC answer comparison, which never calls verify. The other way
round, ``CKF_VERIFY`` alone is enough to give C_Verify the bundled MAC and
a changed one. The round trip still needs both. Selection is per scenario
(and cached per scenario), so the KAT scenario admits one-way symmetric
MACs with a usable vector row while the round-trip scenario -- and
sign-only asymmetric mechanisms -- stay exactly as strict as before.
"""

from __future__ import annotations

import hmac
from types import SimpleNamespace
from typing import Any
from unittest.mock import Mock

import pytest

from pkcs11_check._plugin_selection import is_sign_kat_body
from pkcs11_check.raw import types_std as ck
from pkcs11_check.raw.rv import CkrAssertionError
from pkcs11_check.testcases import test_mech_sign as sign
from pkcs11_check.testcases.mechanism_catalog import MechanismCatalog, MechEntry
from pkcs11_check.testcases.mechanism_registry import MechConfig
from pkcs11_check.testcases.mechanism_selection import (
    MAC_KAT,
    SIGN_VERIFY_ROUNDTRIP,
    select_for_scenario,
)

_SIGN = int(ck.CKF_SIGN)
_VERIFY = int(ck.CKF_VERIFY)
_BOTH = _SIGN | _VERIFY


def _catalog(flags_by_name: dict[str, int]) -> MechanismCatalog:
    info = {name: {"flags": flags} for name, flags in flags_by_name.items()}
    return MechanismCatalog.from_manifest(SimpleNamespace(mechanism_info=info))


def _names(catalog: MechanismCatalog, scenario: str) -> list[str]:
    return [entry.mech_name for entry in catalog.filter_for_scenario(scenario)]


def test_sign_only_hmac_selects_for_kat_only() -> None:
    catalog = _catalog({"SHA256_HMAC": _SIGN, "SHA384_HMAC": _BOTH})
    assert _names(catalog, MAC_KAT) == ["SHA256_HMAC", "SHA384_HMAC"]
    assert _names(catalog, SIGN_VERIFY_ROUNDTRIP) == ["SHA384_HMAC"]


def test_two_way_and_unusable_selectors_unchanged() -> None:
    catalog = _catalog(
        {
            "SHA256_HMAC": _BOTH,
            "SHA384_HMAC": _VERIFY,
            "SHA512_HMAC": 0,
        }
    )
    assert _names(catalog, MAC_KAT) == ["SHA256_HMAC", "SHA384_HMAC"]
    assert _names(catalog, SIGN_VERIFY_ROUNDTRIP) == ["SHA256_HMAC"]


def test_sign_only_pss_stays_out_of_both() -> None:
    catalog = _catalog({"SHA256_RSA_PKCS_PSS": _SIGN, "SHA384_RSA_PKCS_PSS": _BOTH})
    assert _names(catalog, MAC_KAT) == ["SHA384_RSA_PKCS_PSS"]
    assert _names(catalog, SIGN_VERIFY_ROUNDTRIP) == ["SHA384_RSA_PKCS_PSS"]
    (entry,) = [e for e in catalog.all_entries() if e.mech_name == "SHA256_RSA_PKCS_PSS"]
    decision = select_for_scenario(entry, MAC_KAT)
    assert not decision.selected
    assert [reason.code for reason in decision.reasons] == ["asymmetric_requires_verify"]


def test_sign_only_without_a_usable_row_keeps_its_own_reason() -> None:
    # Numeric identity decides (tier-2 R1 F3): the file's rows are labelled
    # SHA256, so a SHA512 entry has no usable row whatever its name reads.
    entry = MechEntry(
        mech_id=int(ck.CKM_SHA512_HMAC),
        mech_name="UNRELATED_MECHANISM",
        flags=_SIGN,
        min_key_size=0,
        max_key_size=0,
        config=MechConfig(vector_file="hmac_sha256.json"),
    )
    decision = select_for_scenario(entry, MAC_KAT)
    assert not decision.selected
    assert [reason.code for reason in decision.reasons] == ["no_usable_mac_vector"]


def test_sign_only_cast_alias_selects_for_kat_only() -> None:
    """Rows labelled CAST128 answer CAST5 entries: same id, shared matcher."""
    catalog = _catalog({"CAST5_MAC": _SIGN, "CAST5_MAC_GENERAL": _SIGN})
    assert _names(catalog, MAC_KAT) == ["CAST5_MAC", "CAST5_MAC_GENERAL"]
    assert _names(catalog, SIGN_VERIFY_ROUNDTRIP) == []


def test_shared_row_predicate_truth_table() -> None:
    """Collection and the KAT body filter rows identically (tier-2 R1 F3)."""
    from pkcs11_check.testcases.mechanism_vectors import vector_row_matches_mechanism as match

    cast_id = int(ck.CKM_CAST5_MAC)
    assert match({"mechanism_name": "CKM_CAST128_MAC"}, cast_id)
    assert match({"mechanism_name": "CAST5_MAC"}, cast_id)
    assert match({}, cast_id)
    assert match({"mechanism_name": ""}, cast_id)
    assert not match({"mechanism_name": "CKM_NO_SUCH_MECHANISM"}, cast_id)
    assert not match({"mechanism_name": "CKM_SHA256_HMAC"}, cast_id)


def test_missing_sign_flag_without_an_answer_keeps_the_flag_reason() -> None:
    entry = MechEntry(
        mech_id=int(ck.CKM_SHA512_HMAC),
        mech_name="SHA512_HMAC",
        flags=_VERIFY,
        min_key_size=0,
        max_key_size=0,
        config=MechConfig(vector_file="hmac_sha256.json"),
    )
    decision = select_for_scenario(entry, MAC_KAT)
    assert not decision.selected
    assert [reason.code for reason in decision.reasons] == ["missing_flags"]


def test_scenario_caches_do_not_leak_across_methods() -> None:
    """Each scenario keeps its own cached entry list on a warm cache."""
    from pkcs11_check._plugin_selection import _selected_entries_for_scenario

    catalog = _catalog({"SHA256_HMAC": _SIGN, "SHA384_HMAC": _BOTH})
    config = SimpleNamespace(stash={})
    first = {
        scenario: _selected_entries_for_scenario(catalog, config, scenario)
        for scenario in (MAC_KAT, SIGN_VERIFY_ROUNDTRIP)
    }
    assert [e.mech_name for e in first[MAC_KAT]] == ["SHA256_HMAC", "SHA384_HMAC"]
    assert [e.mech_name for e in first[SIGN_VERIFY_ROUNDTRIP]] == ["SHA384_HMAC"]
    for scenario in (SIGN_VERIFY_ROUNDTRIP, MAC_KAT):
        again = _selected_entries_for_scenario(catalog, config, scenario)
        assert again is first[scenario]


def test_kat_body_predicate_matches_only_the_kat() -> None:
    assert is_sign_kat_body(sign.TestMechSignKAT.test_kat_vector)
    assert not is_sign_kat_body(sign.TestMechSignRoundtrip.test_roundtrip)
    assert not is_sign_kat_body(test_kat_body_predicate_matches_only_the_kat)
    assert not is_sign_kat_body(None)


def test_hmac_kat_body_signs_once_and_never_verifies(monkeypatch: Any) -> None:
    catalog = _catalog({"SHA256_HMAC": _SIGN})
    (entry,) = catalog.all_entries()
    assert select_for_scenario(entry, MAC_KAT).selected
    rs = SimpleNamespace(raw=object(), sh=7)
    events: list[str] = []
    live: dict[int, bytes] = {}

    def provision(session: Any, kind: int, value: bytes, *, attrs: dict[int, Any]) -> int:
        assert session is rs
        assert attrs[ck.CKA_SIGN] and not attrs.get(ck.CKA_VERIFY)
        assert not attrs[ck.CKA_TOKEN]
        events.append("setup")
        live[4] = value
        return 4

    def compute(raw: Any, sh: int, key: int, mech: int, msg: bytes, *, mech_param: Any) -> bytes:
        assert raw is rs.raw and sh == rs.sh and mech == int(ck.CKM_SHA256_HMAC)
        assert mech_param is None
        events.append("sign")
        return hmac.digest(live[key], msg, "sha256")

    def release(raw: Any, sh: int, key: int) -> None:
        assert raw is rs.raw and sh == rs.sh
        del live[key]
        events.append("release")

    monkeypatch.setattr(sign, "import_secret_key_negotiated", provision)
    monkeypatch.setattr(sign, "sign_single", compute)
    monkeypatch.setattr(sign, "verify_single", Mock(side_effect=AssertionError("verify called")))
    monkeypatch.setattr(sign, "destroy_quietly", release)
    sign.TestMechSignKAT().test_kat_vector(rs, entry, None)
    assert events == ["setup", "sign", "release"]
    assert not live


def _verify_only_module(monkeypatch: Any, verdict: Any) -> list[tuple[bytes, Any]]:
    """A module that has HMAC-SHA256 for C_Verify only: what it was asked, and what it gets."""
    asked: list[tuple[bytes, Any]] = []

    def verify(raw: Any, sh: int, key: bytes, mech: Any, data: bytes, mac: bytes, **_: Any) -> bool:
        genuine = mac == hmac.digest(key, data, "sha256")
        asked.append((mac, genuine))
        return bool(verdict(genuine))

    def never(*_a: Any, **_k: Any) -> bytes:
        raise AssertionError("C_Sign is not offered")

    def import_key(_rs: Any, _type: int, value: bytes, *, attrs: dict[int, Any]) -> bytes:
        assert attrs == {ck.CKA_VERIFY: True, ck.CKA_TOKEN: False}
        return value

    monkeypatch.setattr(sign, "import_secret_key_negotiated", import_key)
    monkeypatch.setattr(sign, "sign_single", never)
    monkeypatch.setattr(sign, "verify_single", verify)
    monkeypatch.setattr(sign, "destroy_quietly", lambda *a, **k: None)
    return asked


def _run_verify_only_kat() -> None:
    (entry,) = _catalog({"SHA256_HMAC": _VERIFY}).filter_for_scenario(MAC_KAT)
    rs: Any = SimpleNamespace(raw=object(), sh=1)
    sign.TestMechSignKAT().test_kat_vector(rs, entry, None)


def test_verify_only_mac_takes_the_answer_and_refuses_a_changed_one(monkeypatch: Any) -> None:
    asked = _verify_only_module(monkeypatch, lambda genuine: genuine)
    _run_verify_only_kat()
    assert [genuine for _, genuine in asked] == [True, False] * (len(asked) // 2)
    assert asked


def test_verify_only_mac_that_takes_everything_fails(monkeypatch: Any) -> None:
    _verify_only_module(monkeypatch, lambda genuine: True)
    with pytest.raises(pytest.fail.Exception, match="changed MAC"):
        _run_verify_only_kat()


def test_verify_only_mac_that_refuses_the_answer_fails(monkeypatch: Any) -> None:
    _verify_only_module(monkeypatch, lambda genuine: False)
    with pytest.raises(pytest.fail.Exception, match="wrong verification verdict"):
        _run_verify_only_kat()


def test_verify_only_mac_that_does_not_start_is_an_expected_failure(monkeypatch: Any) -> None:
    def refuse(_genuine: bool) -> bool:
        raise CkrAssertionError(
            "C_VerifyInit: CKR_FUNCTION_FAILED",
            int(ck.CKR_FUNCTION_FAILED),
            operation="C_VerifyInit",
        )

    _verify_only_module(monkeypatch, refuse)
    with pytest.raises(pytest.xfail.Exception, match="operation refused"):
        _run_verify_only_kat()
