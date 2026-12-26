"""Observe tokens for a URI selection and re-confirm it in every process that uses it.

A URI is resolved once to a slot position. The result, the *binding*, is a string that
the parent hands to each child process in ``PKCS11_CHECK_TARGET_BINDING``. Whoever
reads the token-present slot list there (``raw.bootstrap.get_slot_ids``) first
re-confirms that the bound position still holds the same token.

Only read-only calls are made: C_GetTokenInfo and, for slot attributes, C_GetSlotInfo.
No message here contains a selector or token value.
"""

from __future__ import annotations

import hashlib
import json
import os
import sys
from collections.abc import Callable, Iterator, Mapping, Sequence
from contextlib import contextmanager
from ctypes import Structure
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from pkcs11_check.core.call_counters import counted_bucket
from pkcs11_check.core.pkcs11_uri import Pkcs11URI, URIError, parse_pkcs11_uri
from pkcs11_check.core.target_selection import SlotObservation, TargetSelectionError, resolve_uri
from pkcs11_check.raw.bootstrap import (
    TARGET_BINDING_ENV,
    UnconfirmedSlotListError,
    resolve_slot_id,
    target_not_confirmed,
)
from pkcs11_check.raw.rv import ckr_name
from pkcs11_check.raw.struct_evidence import observe_structure
from pkcs11_check.raw.types_std import CK_SLOT_INFO, CK_TOKEN_INFO, CKR_OK

_TOKEN_MEMBERS = {
    "label": "token",
    "serialNumber": "serial",
    "manufacturerID": "manufacturer",
    "model": "model",
}
_SLOT_MEMBERS = {"slotDescription": "slot-description", "manufacturerID": "slot-manufacturer"}


@dataclass(frozen=True, slots=True)
class TokenRead:
    """What one confirmed observation (two reads) of one slot established."""

    #: Fields equal in both reads, under URI attribute names.
    observation: SlotObservation = field(repr=False)
    #: Members of the first C_GetTokenInfo, for display.
    first: Mapping[str, bytes] = field(repr=False)
    token_ckrs: tuple[int, ...]
    slot_ckrs: tuple[int, ...]
    #: A token member differed between the two reads.
    changed: bool
    flags: int | None
    #: Digest of the confirmed token fields; None without a confirmed label or serial.
    identity: str | None


def _observe(
    layout: type[Structure], invoke: Callable[[Any], int], members: Sequence[str]
) -> tuple[dict[str, bytes], dict[str, bytes], tuple[int, ...]]:
    """(first read, members equal in both reads, return values)."""
    seen = observe_structure(layout, invoke, members)
    if seen.ckrs != (0, 0):
        return (dict(seen.samples[0]) if seen.samples else {}), {}, seen.ckrs
    first, second = seen.samples
    return dict(first), {k: v for k, v in first.items() if second.get(k) == v}, seen.ckrs


def _text(confirmed: Mapping[str, bytes], names: Mapping[str, str]) -> dict[str, str]:
    """Remove the standard blank padding; anything else unusual stays unknown."""
    fields = {}
    for member, attribute in names.items():
        if member not in confirmed:
            continue
        try:
            value = confirmed[member].rstrip(b" ").decode("utf-8")
        except UnicodeDecodeError:
            continue
        if "\0" not in value:
            fields[attribute] = value
    return fields


def read_token(raw: Any, raw_id: int, *, with_slot_info: bool) -> TokenRead:
    """Observe one slot's token (and optionally slot) information."""
    members = (*_TOKEN_MEMBERS, "flags")
    first, confirmed, token_ckrs = _observe(
        CK_TOKEN_INFO, lambda out: raw.C_GetTokenInfo(raw_id, out), members
    )
    slot: dict[str, bytes] = {}
    slot_ckrs: tuple[int, ...] = ()
    if with_slot_info:
        _, slot, slot_ckrs = _observe(
            CK_SLOT_INFO, lambda out: raw.C_GetSlotInfo(raw_id, out), tuple(_SLOT_MEMBERS)
        )
    fields = {**_text(confirmed, _TOKEN_MEMBERS), **_text(slot, _SLOT_MEMBERS)}
    changed = token_ckrs == (0, 0) and any(
        member in first and member not in confirmed for member in _TOKEN_MEMBERS
    )
    identity = None
    if "token" in fields or "serial" in fields:
        data = [confirmed[m].hex() if m in confirmed else None for m in _TOKEN_MEMBERS]
        identity = hashlib.sha256(json.dumps(data).encode("ascii")).hexdigest()
    flags = confirmed.get("flags")
    return TokenRead(
        observation=SlotObservation(raw_id, fields),
        first=first,
        token_ckrs=token_ckrs,
        slot_ckrs=slot_ckrs,
        changed=changed,
        flags=None if flags is None else int.from_bytes(flags, sys.byteorder),
        identity=identity,
    )


def _needs_slot_info(uri: Pkcs11URI) -> bool:
    return uri.slot_description is not None or uri.slot_manufacturer is not None


def select_by_uri(raw: Any, positions: Sequence[int | None], uri_text: str) -> tuple[int, str]:
    """Return (slot position, token identity) of the one token the URI matches."""
    uri = parse_pkcs11_uri(uri_text)
    rows: list[SlotObservation | None] = []
    identities: list[str | None] = []
    for raw_id in positions:
        identity = None
        if raw_id is None:
            rows.append(None)
        elif uri.slot_id is not None and raw_id != uri.slot_id:
            rows.append(SlotObservation(raw_id, {}))
        else:
            read = read_token(raw, raw_id, with_slot_info=_needs_slot_info(uri))
            rows.append(read.observation)
            identity = read.identity
        identities.append(identity)
    index = resolve_uri(uri, rows)
    identity = identities[index]
    if identity is None:
        raise TargetSelectionError(
            "unconfirmed", "The token label and serial number could not be confirmed"
        )
    return index, identity


class WrongSlotError(ValueError):
    """The options name no token of the module, or more than one: a mistake of the user."""


def choose_slot(
    raw: Any, positions: Sequence[int | None], slot: int, uri_text: str | None
) -> tuple[int, int]:
    """Return (slot position, slot ID) for ``--slot`` and ``--uri``.

    A module that does not say which slots or tokens it has raises another error than
    ``WrongSlotError``, so a command can tell the two apart in its exit code.
    """
    try:
        if uri_text is not None:
            slot, _ = select_by_uri(raw, positions, uri_text)
        slot_id = resolve_slot_id(positions, slot)
    except UnconfirmedSlotListError:
        raise
    except TargetSelectionError as exc:
        if exc.code == "unconfirmed":
            raise
        raise WrongSlotError(str(exc)) from None
    except (ValueError, IndexError) as exc:
        raise WrongSlotError(str(exc)) from None
    assert slot_id is not None  # `resolve_slot_id` refuses a position without an ID.
    return slot, slot_id


def encode_binding(uri: str, module: Path, slot_index: int, raw_id: int, identity: str) -> str:
    """Serialize a selection. Deterministic, so a resumed run gets the same string."""
    return json.dumps(
        {
            "module": str(module.resolve()),
            "uri": uri,
            "slot_index": slot_index,
            "raw_id": raw_id,
            "identity": identity,
        },
        sort_keys=True,
        separators=(",", ":"),
    )


def _decode_binding(binding: str) -> tuple[str, Pkcs11URI, int, int, str]:
    try:
        data = json.loads(binding)
        module, identity = data["module"], data["identity"]
        slot_index, raw_id = data["slot_index"], data["raw_id"]
        uri = parse_pkcs11_uri(data["uri"])
        if not (isinstance(module, str) and isinstance(identity, str)):
            raise TypeError
        if not (type(slot_index) is int and slot_index >= 0 and type(raw_id) is int):
            raise TypeError
    except (ValueError, TypeError, KeyError, AttributeError, URIError):
        raise target_not_confirmed("The inherited token selection is damaged") from None
    return module, uri, slot_index, raw_id, identity


def _is_other_module(raw: Any, bound: str) -> bool:
    """True only when both files exist and provably differ (a throwaway or mock module)."""
    path = getattr(raw, "library_path", None)
    if not isinstance(path, str):
        return False
    try:
        return not os.path.samefile(path, bound)
    except OSError:
        return False


def check_bound_target(raw: Any, positions: Sequence[int | None], binding: str) -> None:
    """Refuse unless the bound position still holds the selected token.

    ``positions`` is the token-present slot list just read. A position the module did
    not confirm is left to the caller's usual refusal, exactly as with ``--slot``.
    Every refusal is a TargetNotConfirmedError; a crash is left alone.
    """
    module, uri, slot_index, raw_id, identity = _decode_binding(binding)
    if _is_other_module(raw, module):
        return
    changed = target_not_confirmed(
        "The token selected by --uri changed, moved or can no longer be confirmed; select it again"
    )
    if slot_index >= len(positions):
        raise changed
    if positions[slot_index] is None:
        return
    if positions[slot_index] != raw_id:
        raise changed
    try:
        # The harness's own calls, never to be read as something a test exercised.
        with counted_bucket("session_provisioning"):
            read = read_token(raw, raw_id, with_slot_info=_needs_slot_info(uri))
    except AttributeError:
        # Left alone, a missing function would be reported as a skipped test.
        raise target_not_confirmed(
            "The token selected by --uri cannot be confirmed: the module lacks a function "
            "that reads its identity"
        ) from None
    for operation, ckrs in (
        ("C_GetTokenInfo", read.token_ckrs),
        ("C_GetSlotInfo", read.slot_ckrs),
    ):
        for rv in ckrs:
            if rv != CKR_OK:
                raise target_not_confirmed(
                    f"The token selected by --uri cannot be confirmed: {operation} "
                    f"returned {ckr_name(rv)}",
                    rv,
                )
    try:
        resolve_uri(uri, [read.observation])
    except TargetSelectionError:
        raise changed from None
    if read.identity != identity:
        raise changed


@contextmanager
def without_target_binding() -> Iterator[None]:
    """Suspend the binding where it does not apply, such as for a sacrificial token."""
    previous = os.environ.pop(TARGET_BINDING_ENV, None)
    try:
        yield
    finally:
        if previous is not None:
            os.environ[TARGET_BINDING_ENV] = previous
