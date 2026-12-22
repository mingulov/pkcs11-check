"""Resolve immutable confirmed inventory without calls, fallback, or identity disclosure."""

from collections.abc import Hashable, Iterable
from dataclasses import dataclass, field
from itertools import combinations
from typing import Literal

from .pkcs11_uri import SLOT_ID_BITS, Pkcs11URI, URIError, format_pkcs11_uri

type SelectionCode = Literal[
    "alias", "ambiguous", "changed", "conflict", "invalid_index", "no_match", "unconfirmed"
]


class TargetSelectionError(ValueError):
    """Safe user-facing selection error; use code rather than parsing its message."""

    def __init__(self, code: SelectionCode, message: str) -> None:
        super().__init__(message)
        self.code = code


@dataclass(frozen=True, slots=True)
class TargetSelector:
    """None/None is the implicit existing index zero, not an explicit selection."""

    slot: int | None = None
    uri: Pkcs11URI | None = field(default=None, repr=False)

    def __post_init__(self) -> None:
        if self.slot is not None and self.uri is not None:
            raise TargetSelectionError("conflict", "Conflicting slot and URI selectors")
        if self.slot is not None and (type(self.slot) is not int or self.slot < 0):
            raise TargetSelectionError("invalid_index", "Slot index must be a nonnegative integer")
        if self.uri is not None:
            format_pkcs11_uri(self.uri)

    @property
    def explicit(self) -> bool:
        return self.slot is not None or self.uri is not None


@dataclass(frozen=True, slots=True)
class SlotObservation:
    """One token-present position; None fields are unknown, not empty."""

    raw_id: int | None
    token: str | None = field(default=None, repr=False)
    serial: str | None = field(default=None, repr=False)
    manufacturer: str | None = field(default=None, repr=False)
    model: str | None = field(default=None, repr=False)
    slot_description: str | None = field(default=None, repr=False)
    slot_manufacturer: str | None = field(default=None, repr=False)
    token_firmware: tuple[int, int] | None = field(default=None, compare=False, repr=False)

    def __post_init__(self) -> None:
        v = self.raw_id
        if v is not None and (type(v) is not int or not 0 <= v < (1 << SLOT_ID_BITS)):
            raise TargetSelectionError("unconfirmed", "Invalid raw slot ID observation")

    def attributes(self) -> dict[str, str | int]:
        """Confirmed fields only, in the same vocabulary as the URI codec."""
        return Pkcs11URI(
            self.token,
            self.serial,
            self.manufacturer,
            self.model,
            self.raw_id,
            self.slot_description,
            self.slot_manufacturer,
        ).attributes()


@dataclass(frozen=True, slots=True)
class TokenInventory:
    """Ordered observed positions, possibly with holes or an unconfirmed extent."""

    slots: tuple[SlotObservation | None, ...] = field(repr=False)
    complete: bool = True


@dataclass(frozen=True, slots=True)
class ResolvedTarget:
    """A run-local selection, not a proof of backend identity or reservation."""

    selector: TargetSelector
    slot_index: int
    raw_id: int
    observation: SlotObservation = field(repr=False)


@dataclass(frozen=True, slots=True)
class CopyableURI:
    uri: Pkcs11URI | None = field(repr=False)
    transient: bool
    reason: str | None = None


def resolve_target(selector: TargetSelector, inventory: TokenInventory) -> ResolvedTarget:
    """Prove exactly one complete URI match, or use one confirmed ordinal position."""
    if selector.uri is None:
        index = 0 if selector.slot is None else selector.slot
        if index >= len(inventory.slots):
            if not inventory.complete:
                raise TargetSelectionError("unconfirmed", "Preflight slot index is unconfirmed")
            if not inventory.slots:
                raise TargetSelectionError("no_match", "No present-token slots")
            raise TargetSelectionError("invalid_index", f"Slot index {index} is not present")
        row = inventory.slots[index]
        if row is None or row.raw_id is None:
            raise TargetSelectionError("unconfirmed", "Selected slot index is unconfirmed")
        return ResolvedTarget(selector, index, row.raw_id, row)

    expected = selector.uri.attributes()
    partial = not inventory.complete
    matched = None
    for index, row in enumerate(inventory.slots):
        if row is None:
            partial = True
            continue
        actual = row.attributes()
        if any(actual[key] != value for key, value in expected.items() if key in actual):
            continue  # A confirmed mismatch excludes even a partially read row.
        if row.raw_id is None or not expected.keys() <= actual.keys():
            partial = True
            continue
        if matched is not None:
            raise TargetSelectionError("ambiguous", "Target URI is ambiguous")
        matched = ResolvedTarget(selector, index, row.raw_id, row)
    if partial:
        raise TargetSelectionError("unconfirmed", "Target URI uniqueness is unconfirmed")
    if matched is None:
        raise TargetSelectionError("no_match", "No matching target for URI")
    return matched


def recheck_target(bound: ResolvedTarget, inventory: TokenInventory) -> ResolvedTarget:
    """Validate the existing position, raw slot and every formerly known identity field."""
    try:
        current = resolve_target(bound.selector, inventory)
    except TargetSelectionError:
        raise TargetSelectionError(
            "changed", "Bound target changed or is no longer confirmed"
        ) from None
    old, new = bound.observation.attributes(), current.observation.attributes()
    if (
        current.slot_index != bound.slot_index
        or current.raw_id != bound.raw_id
        or any(new.get(key) != value for key, value in old.items())
    ):
        raise TargetSelectionError("changed", "Bound target changed or is no longer confirmed")
    return current


def copyable_uri(slot_index: int, inventory: TokenInventory) -> CopyableURI:
    """Prefer useful stable constraints; emit the raw ID only if it can be re-resolved."""
    try:
        exact = resolve_target(TargetSelector(slot=slot_index), inventory)
    except TargetSelectionError as exc:
        return CopyableURI(None, False, str(exc))
    fields = exact.observation.attributes()
    # Prefer the literal label; add the smallest useful set of other token fields.
    preferred = ("token", "manufacturer", "model", "serial")
    avail = [key for key in preferred if fields.get(key)]
    groups = [avail, [key for key in ("slot-description", "slot-manufacturer") if fields.get(key)]]
    for group in groups:
        choices = [c for n in range(1, len(group) + 1) for c in combinations(group, n)]
        if group is avail and "token" in avail:
            choices.sort(key=lambda c: ("token" not in c, len(c)))
        for names in choices:
            text = {key.replace("-", "_"): v for key in names if isinstance(v := fields[key], str)}
            uri = Pkcs11URI(
                token=text.get("token"),
                serial=text.get("serial"),
                manufacturer=text.get("manufacturer"),
                model=text.get("model"),
                slot_description=text.get("slot_description"),
                slot_manufacturer=text.get("slot_manufacturer"),
            )
            if _uniquely_selects(uri, exact, inventory):
                return CopyableURI(uri, False)
    fallback = Pkcs11URI(slot_id=exact.raw_id)
    if _uniquely_selects(fallback, exact, inventory):
        return CopyableURI(fallback, True, "Stable target URI was not uniquely verified")
    return CopyableURI(None, False, "Target selection is ambiguous or incomplete")


def _uniquely_selects(uri: Pkcs11URI, exact: ResolvedTarget, inventory: TokenInventory) -> bool:
    try:
        result = resolve_target(TargetSelector(uri=uri), inventory)
    except (TargetSelectionError, URIError):
        return False
    return result.slot_index == exact.slot_index and result.raw_id == exact.raw_id


def reject_target_aliases(targets: Iterable[tuple[Hashable | None, ResolvedTarget]]) -> None:
    """Refuse confirmed aliases; different local observations do not prove independence."""
    seen: list[tuple[Hashable | None, ResolvedTarget]] = []
    for context, target in targets:
        right = target.observation
        for prior_context, prior in seen:
            left = prior.observation
            same_slot = (
                context is not None and context == prior_context and target.raw_id == prior.raw_id
            )
            # A matching nonempty confirmed serial and manufacturer are strong local alias
            # evidence; use a model mismatch to rule out collisions only if both are known.
            same_token = bool(
                left.serial
                and left.serial == right.serial
                and left.manufacturer
                and left.manufacturer == right.manufacturer
                and not (left.model and right.model and left.model != right.model)
            )
            if same_slot or same_token:
                raise TargetSelectionError("alias", "Worker selectors identify the same target")
            if (context is None or prior_context is None) and target.raw_id == prior.raw_id:
                raise TargetSelectionError(
                    "unconfirmed", "Worker target independence is unconfirmed"
                )
        seen.append((context, target))
