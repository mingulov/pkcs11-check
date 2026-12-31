"""Evidence gates for profile conclusions used in CI."""

from typing import Any

from pkcs11_check.report.ci_profile import common_profile, mechanism_delta


def _profile(ids: list[int] | None, *, complete: bool = True) -> dict[str, Any]:
    return {
        "inventories": [
            {
                "binding": "recorded-segment",
                "collection": "passed" if complete else "inconclusive",
                "snapshot": {"mechanism_ids": ids},
            }
        ],
        "attempts": [],
    }


def test_inventory_loss_requires_authority_on_both_sides() -> None:
    before = _profile([0x1081, 0x1082])
    after = _profile([0x1082, 0x1087])
    assert mechanism_delta(before, after) == (["CKM_AES_ECB"], ["CKM_AES_GCM"])
    assert mechanism_delta(before, _profile([0x1082], complete=False)) == (None, None)
    assert mechanism_delta(before, _profile(None)) == (None, None)


def test_unknown_peer_precludes_claim_about_every_build() -> None:
    before = _profile([0x1081, 0x1082])
    after = _profile([0x1082, 0x1087])
    complete = common_profile({"a": before, "b": after})
    assert complete["common_advertised"] == ["CKM_AES_CBC"]
    assert complete["common_exercised"] == []
    partial = common_profile({"a": before, "b": after, "c": None})
    assert partial["common_advertised"] is None
    assert partial["common_exercised"] is None
    assert partial["measured"] == 2
