"""Normal immutable inventory controls; no provider access."""

import pytest

from pkcs11_check.core.pkcs11_uri import Pkcs11URI, format_pkcs11_uri, parse_pkcs11_uri
from pkcs11_check.core.target_selection import (
    SlotObservation,
    TargetSelectionError,
    TargetSelector,
    TokenInventory,
    copyable_uri,
    recheck_target,
    reject_target_aliases,
    resolve_target,
)


def test_exact_target_selector_and_explicit_zero():
    inv = TokenInventory(
        (
            SlotObservation(42, "Lab-1", "000731"),
            SlotObservation(0, "Lab-10", "000732"),
            SlotObservation(9, "Lab-1", "000733"),
        )
    )
    assert not TargetSelector().explicit and TargetSelector(slot=0).explicit
    assert resolve_target(TargetSelector(), inv).raw_id == 42
    assert resolve_target(TargetSelector(slot=1), inv).raw_id == 0
    for uri, want in {
        "slot-id=0": (1, 0),
        "token=Lab-10": (1, 0),
        "token=Lab-1;serial=000733": (2, 9),
    }.items():
        target = resolve_target(TargetSelector(uri=parse_pkcs11_uri("pkcs11:" + uri)), inv)
        assert (target.slot_index, target.raw_id) == want
    for uri, code in (
        ("token=Lab-1", "ambiguous"),
        ("token=Lab", "no_match"),
        ("token=Lab-1;serial=000732", "no_match"),
        ("token=lab-10", "no_match"),
    ):
        with pytest.raises(TargetSelectionError) as err:
            resolve_target(TargetSelector(uri=parse_pkcs11_uri("pkcs11:" + uri)), inv)
        assert err.value.code == code
    with pytest.raises(TargetSelectionError, match="Conflicting"):
        TargetSelector(slot=0, uri=Pkcs11URI(token="Lab-10"))


def test_unknown_is_not_a_confirmed_empty_field_or_nonmatching_hole():
    a, b = SlotObservation(0, "QA", ""), SlotObservation(1, "QB")
    inv = TokenInventory((a, b))
    assert resolve_target(TargetSelector(uri=Pkcs11URI(token="QA", serial="")), inv).raw_id == 0
    for selector, unknown in (
        (TargetSelector(uri=Pkcs11URI(serial="")), inv),
        (TargetSelector(uri=Pkcs11URI(slot_id=0)), TokenInventory((a, None))),
        (TargetSelector(uri=Pkcs11URI(token="QA")), TokenInventory((a, b), complete=False)),
        (TargetSelector(slot=0), TokenInventory((None, a))),
    ):
        with pytest.raises(TargetSelectionError, match="unconfirmed"):
            resolve_target(selector, unknown)
    assert resolve_target(TargetSelector(slot=1), TokenInventory((None, a))).raw_id == 0


def test_refuse_mutated_binding_but_fresh_uri_can_follow_identity():
    a, b = SlotObservation(0, "one", "private serial", "Model"), SlotObservation(8, "two")
    for selector in (TargetSelector(slot=0), TargetSelector(uri=Pkcs11URI(token="one"))):
        bound = resolve_target(selector, TokenInventory((a, b)))
        assert "private serial" not in repr(bound)
        assert recheck_target(bound, TokenInventory((a, b))) == bound
        for rows in (
            (b, a),
            (SlotObservation(0, "one", "other"), b),
            (SlotObservation(0, "one"), b),
        ):
            with pytest.raises(TargetSelectionError, match="changed"):
                recheck_target(bound, TokenInventory(rows))
    assert (
        resolve_target(
            TargetSelector(uri=Pkcs11URI(token="one")), TokenInventory((b, a))
        ).slot_index
        == 1
    )


def test_copyable_and_alias_constancy():
    a, b, c = (
        SlotObservation(4, "Lab", "01", "M", "V"),
        SlotObservation(0, "Lab", "02", "M", "V"),
        SlotObservation(8, "Solo", "03"),
    )
    full = TokenInventory((a, b, c))
    stable = copyable_uri(1, full)
    assert stable.uri is not None and not stable.transient
    assert format_pkcs11_uri(stable.uri) == "pkcs11:token=Lab;serial=02"
    fall = copyable_uri(1, TokenInventory((a, b, c, SlotObservation(9))))
    assert (
        fall.uri is not None
        and fall.transient
        and format_pkcs11_uri(fall.uri) == "pkcs11:slot-id=0"
    )
    assert copyable_uri(0, TokenInventory((None,))).uri is None
    target = resolve_target(TargetSelector(slot=1), full)
    alias = resolve_target(TargetSelector(uri=stable.uri), full)
    same_elsewhere = resolve_target(
        TargetSelector(slot=0),
        TokenInventory((SlotObservation(5, "Changed display", "02", "M", "V"),)),
    )
    reject_target_aliases(
        [("left", target), ("right", resolve_target(TargetSelector(slot=0), full))]
    )
    for prior, other in (("same", alias), ("other", same_elsewhere)):
        with pytest.raises(TargetSelectionError, match="same target"):
            reject_target_aliases([("same", target), (prior, other)])
