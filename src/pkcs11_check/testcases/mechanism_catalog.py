"""Mechanism catalog for test parametrization.

Built from CapabilityManifest + MechanismRegistry. Provides filtered
lists of (mech_id, mech_name, info, config) tuples for pytest parametrization.
"""

from __future__ import annotations

from dataclasses import dataclass, replace
from typing import Any

from pkcs11_check.raw.extensions import STANDARD_MECHANISM_IDS
from pkcs11_check.raw.metadata_std import MECHANISM_NAMES
from pkcs11_check.raw.types_std import CKM_AES_GMAC
from pkcs11_check.testcases.mechanism_registry import (
    MECHANISM_REGISTRY,
    MechConfig,
    ParamRecipe,
)


@dataclass
class MechEntry:
    """A single mechanism entry with runtime info + registry config."""

    mech_id: int
    mech_name: str
    flags: int
    min_key_size: int | None
    max_key_size: int | None
    config: MechConfig | None  # None for unregistered/vendor mechanisms
    # Set when the flags could not be confirmed. ``flags`` then holds the bits the module
    # certainly set, so its tests still run, or 0 when nothing is known. Bounds are
    # independent observations, including when both were measured as 0.
    info_error: str | None = None
    info_ckrs: tuple[int, ...] = ()


def _config_for(mech_id: int, interface_version: str | None) -> MechConfig | None:
    """The registry entry, with the parameter that the version of the module's interface has."""
    config = MECHANISM_REGISTRY.get(mech_id)
    if config is not None and mech_id == CKM_AES_GMAC and interface_version == "2.40":
        # CK_GCM_PARAMS came with 3.0. Before: "a 12 byte initialization vector".
        return replace(config, param_recipe=ParamRecipe("iv", {"iv_len": 12}))
    return config


class MechanismCatalog:
    """Catalog of mechanisms available on the current module."""

    def __init__(self, entries: dict[int, MechEntry]) -> None:
        self._entries = entries

    @classmethod
    def from_manifest(cls, manifest: Any) -> MechanismCatalog:
        """Build from a CapabilityManifest with mechanism_info."""
        entries: dict[int, MechEntry] = {}
        mech_info = getattr(manifest, "mechanism_info", {}) or {}
        version = getattr(manifest, "interface_version", None)

        # Build reverse map: name -> int (accept both "CKM_AES_CBC" and "AES_CBC")
        name_to_id: dict[str, int] = {}
        for mname, mid in STANDARD_MECHANISM_IDS.items():
            name_to_id[mname] = mid
            short = mname.removeprefix("CKM_")
            if short != mname:
                name_to_id[short] = mid

        for mname, info in mech_info.items():
            mech_id = name_to_id.get(mname)
            if mech_id is None:
                continue
            # Aliases share one entry; the row with the display name wins.
            display = MECHANISM_NAMES.get(mech_id, "")
            if mech_id in entries and f"CKM_{mname.removeprefix('CKM_')}" != display:
                continue
            config = _config_for(mech_id, version)
            # A partial read can still establish flags or either bound.
            # Do not let an unrelated missing field disable a usable flag.
            flags = info.get("flags")
            error = info.get("error") or "unconfirmed mechanism flags"
            entries[mech_id] = MechEntry(
                mech_id=mech_id,
                mech_name=mname,
                flags=flags if flags is not None else info.get("set_flags", 0),
                min_key_size=info.get("min_key_size"),
                max_key_size=info.get("max_key_size"),
                config=config,
                info_error=str(error) if flags is None else None,
                info_ckrs=tuple(info.get("ckrs", ())),
            )
        return cls(entries)

    def filter_by_flag(self, flag: int) -> list[MechEntry]:
        """Return entries where flags & flag is non-zero."""
        return [e for e in self._entries.values() if e.flags & flag]

    def filter_registered(self, flag: int) -> list[MechEntry]:
        """Return entries with flag AND a registry config."""
        return [e for e in self._entries.values() if (e.flags & flag) and e.config is not None]

    def filter_for_scenario(self, scenario: str) -> list[MechEntry]:
        """Return entries selected for a semantic scenario."""
        from pkcs11_check.testcases.mechanism_selection import select_for_scenario

        return [
            entry
            for entry in self._entries.values()
            if select_for_scenario(entry, scenario).selected
        ]

    def filter_unregistered(self) -> list[MechEntry]:
        """Return entries with no registry config (vendor/unknown)."""
        return [e for e in self._entries.values() if e.config is None]

    def all_entries(self) -> list[MechEntry]:
        return list(self._entries.values())

    def get(self, mech_id: int) -> MechEntry | None:
        return self._entries.get(mech_id)
