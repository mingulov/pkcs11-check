"""A standard mechanism spelling is never a vendor name, and always one standard ID (#486)."""

from __future__ import annotations

from collections.abc import Iterator
from types import SimpleNamespace

import pytest

from pkcs11_check.plugin import register_cli_vendor_mechanisms
from pkcs11_check.raw import metadata_std, types_std
from pkcs11_check.raw.extensions import (
    clear_extensions,
    lookup_mechanism_id,
    register_extension,
    standard_mechanism_id,
)

_STANDARD = {
    name: int(value)
    for name, value in vars(types_std).items()
    if name.startswith("CKM_") and isinstance(value, types_std.CKM)
}
_ALIASES = sorted(set(_STANDARD) - set(metadata_std.MECHANISM_NAMES.values()))


@pytest.fixture(autouse=True)
def _clean() -> Iterator[None]:
    clear_extensions()
    yield
    clear_extensions()


def test_the_header_has_aliases_to_test() -> None:
    assert "CKM_EC_KEY_PAIR_GEN" in _ALIASES


@pytest.mark.parametrize("name", sorted(_STANDARD))
def test_every_standard_spelling_is_refused_and_resolved(name: str) -> None:
    short = name.removeprefix("CKM_")
    for spelling in (name, short):
        assert standard_mechanism_id(spelling) == _STANDARD[name]
        with pytest.raises(ValueError, match="standard mechanism name"):
            register_extension(namespace="vendor", mechanisms={0x80001234: spelling})
        with pytest.raises(ValueError, match="standard mechanism name"):
            register_cli_vendor_mechanisms([f"{spelling}=0x80001234"])


def test_a_genuine_vendor_name_is_still_accepted() -> None:
    register_cli_vendor_mechanisms(["KMAC_128=0x80001234"])
    assert lookup_mechanism_id("KMAC_128") == 0x80001234
    assert standard_mechanism_id("KMAC_128") is None
    assert standard_mechanism_id("RSA_PKCS_KEY_PAIR_GEN") == 0


def test_two_vendors_with_one_name_stay_ambiguous() -> None:
    register_extension(namespace="a", mechanisms={0x80000001: "CKM_X_THING"})
    register_extension(namespace="b", mechanisms={0x80000002: "CKM_X_THING"})
    assert lookup_mechanism_id("X_THING") is None


def test_packing_resolves_an_alias_to_its_standard_id() -> None:
    from pkcs11_check.testcases.conftest import resolve_mechanism_or_skip

    for name in _ALIASES:
        assert int(resolve_mechanism_or_skip(name)) == _STANDARD[name]
        assert int(resolve_mechanism_or_skip(name.removeprefix("CKM_"))) == _STANDARD[name]


def _manifest(*names: str) -> SimpleNamespace:
    return SimpleNamespace(mechanism_info={name: {"flags": 0} for name in names})


def test_catalog_keeps_an_alias_row() -> None:
    from pkcs11_check.testcases.mechanism_catalog import MechanismCatalog

    for name in _ALIASES:
        for spelling in (name, name.removeprefix("CKM_")):
            catalog = MechanismCatalog.from_manifest(_manifest(spelling))
            assert [e.mech_id for e in catalog.all_entries()] == [_STANDARD[name]]


@pytest.mark.parametrize(
    "names",
    [
        ("CKM_ECDSA_KEY_PAIR_GEN", "CKM_EC_KEY_PAIR_GEN"),
        ("CKM_EC_KEY_PAIR_GEN", "CKM_ECDSA_KEY_PAIR_GEN"),
    ],
)
def test_two_aliases_are_one_entry_with_the_display_name(names: tuple[str, str]) -> None:
    from pkcs11_check.testcases.mechanism_catalog import MechanismCatalog

    catalog = MechanismCatalog.from_manifest(_manifest(*names))
    display = metadata_std.MECHANISM_NAMES[_STANDARD["CKM_EC_KEY_PAIR_GEN"]]
    assert [e.mech_name for e in catalog.all_entries()] == [display]


def test_capability_identity_knows_the_aliases() -> None:
    from pkcs11_check.core import preflight

    for name in _ALIASES:
        assert preflight._MECHANISM_NAME_TO_ID[name] == _STANDARD[name]


def test_raw_has_mechanism_knows_an_advertised_alias(monkeypatch: pytest.MonkeyPatch) -> None:
    from pkcs11_check import raw_fixtures

    ec = _STANDARD["CKM_EC_KEY_PAIR_GEN"]

    def get_list(_slot: int, array: object, count: object) -> int:
        count._obj.value = 1  # type: ignore[attr-defined]
        if array is not None:
            array[0] = ec  # type: ignore[index]
        return 0

    raw = SimpleNamespace(C_GetMechanismList=get_list)
    monkeypatch.setattr(raw_fixtures, "_raw_mechanism_cache", {})
    monkeypatch.setattr(raw_fixtures, "discovery_epoch_for", lambda *_a: 1)
    for spelling in ("EC_KEY_PAIR_GEN", "CKM_EC_KEY_PAIR_GEN", "ECDSA_KEY_PAIR_GEN"):
        assert raw_fixtures.raw_has_mechanism(raw, 0, spelling)  # type: ignore[arg-type]
    assert not raw_fixtures.raw_has_mechanism(raw, 0, "AES_CBC")  # type: ignore[arg-type]
