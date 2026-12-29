"""The second token of a run, for the tests that use two slots of one module.

Only the user names it (``--other-slot``, ``P11TEST_OTHER_SLOT``, ``other_slot``): any other
slot may hold somebody's real token. The command looks it up once before the run and hands the
result, the *binding*, to each test process, which confirms it before it uses the token.
"""

from __future__ import annotations

import json
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any

from pkcs11_check.core.pkcs11_uri import format_pkcs11_uri, parse_pkcs11_uri

#: What the command found out about the token. Set for test processes only.
SECOND_TOKEN_ENV = "PKCS11_CHECK_SECOND_TOKEN"
OTHER_SLOT_ENV = "P11TEST_OTHER_SLOT"
OTHER_PIN_ENV = "P11TEST_OTHER_PIN"
OTHER_SO_PIN_ENV = "P11TEST_OTHER_SO_PIN"
#: Every variable with a PIN, for processes that must get none.
PIN_ENVIRONMENT = ("P11TEST_PIN", "P11TEST_SO_PIN", OTHER_PIN_ENV, OTHER_SO_PIN_ENV)
#: Everything that tells a test process about a second token.
ENVIRONMENT = (OTHER_SLOT_ENV, OTHER_PIN_ENV, OTHER_SO_PIN_ENV, SECOND_TOKEN_ENV)

HOW_TO_GIVE = (
    "no second token is given: --other-slot (or P11TEST_OTHER_SLOT) names another slot whose "
    "token these tests may use, and P11TEST_OTHER_PIN is the PIN of that token"
)
_NEITHER = "give the position of the slot, as for --slot, or a PKCS#11 URI, as for --uri"


def canonical_selector(value: object) -> str:
    """The one spelling of a selection: a position in digits, or a formatted URI.

    No message repeats the value: a URI has a serial number, and a mistake may be a PIN.
    """
    if isinstance(value, int) and not isinstance(value, bool) and value >= 0:
        return str(value)
    if not isinstance(value, str):
        raise ValueError(_NEITHER)
    text = value.strip()
    if text.lower().startswith("pkcs11:"):
        return format_pkcs11_uri(parse_pkcs11_uri(text))
    if text.isascii() and text.isdigit() and len(text) <= 6:
        return str(int(text))
    raise ValueError(_NEITHER)


def split_selector(selector: str) -> tuple[int | None, str | None]:
    """(position, None) or (None, URI) of a canonical selection."""
    return (int(selector), None) if selector.isdigit() else (None, selector)


def encode(module: Path, selector: str, slot_index: int, raw_id: int, identity: str) -> str:
    """The binding, for `SECOND_TOKEN_ENV`."""
    found = {
        "module": str(module.resolve()),
        "selector": selector,
        "slot_index": slot_index,
        "raw_id": raw_id,
        "identity": identity,
    }
    return json.dumps(found, sort_keys=True, separators=(",", ":"))


def identity_in(binding: str | None) -> str | None:
    """Which token the binding names: the digest of its token information."""
    try:
        return str(json.loads(binding)["identity"]) if binding else None
    except (ValueError, TypeError, KeyError):
        return None


_CHANGED = (
    "The second token (--other-slot) changed, moved or can no longer be confirmed; select it again"
)


def _confirmed(raw: Any, positions: Sequence[int | None], binding: str) -> int:
    from pkcs11_check.core.target_binding import read_token
    from pkcs11_check.raw.bootstrap import target_not_confirmed

    try:
        found = json.loads(binding)
        index, raw_id, identity = found["slot_index"], found["raw_id"], found["identity"]
    except (ValueError, TypeError, KeyError):
        raise target_not_confirmed("The inherited selection of the second token is damaged") from (
            None
        )
    at = positions[index] if type(index) is int and 0 <= index < len(positions) else None
    if at != raw_id or read_token(raw, raw_id, with_slot_info=False).identity != identity:
        raise target_not_confirmed(_CHANGED)
    return int(raw_id)


def confirm_again(raw: Any, slot_id: int, environment: Mapping[str, str]) -> int:
    """``slot_id`` in a new process that a test started, if the second token is still there."""
    from pkcs11_check.raw.bootstrap import slot_positions, target_not_confirmed

    binding = environment.get(SECOND_TOKEN_ENV)
    if binding and _confirmed(raw, slot_positions(raw), binding) != slot_id:
        raise target_not_confirmed(_CHANGED)
    return slot_id


def second_slot_id(raw: Any, selector: str, tested: int, environment: Mapping[str, str]) -> int:
    """The slot ID of the second token, never that of the ``tested`` one.

    Without a binding, as when pytest runs without the command, the selection is looked up here.
    """
    from pkcs11_check.core.call_counters import counted_bucket
    from pkcs11_check.core.target_binding import select_by_uri
    from pkcs11_check.raw.bootstrap import slot_positions

    with counted_bucket("session_provisioning"):
        positions = slot_positions(raw)
        binding = environment.get(SECOND_TOKEN_ENV)
        position, uri = split_selector(selector)
        found: int | None
        if binding:
            found = _confirmed(raw, positions, binding)
        elif uri is not None:
            found = positions[select_by_uri(raw, positions, uri)[0]]
        else:
            assert position is not None
            found = positions[position] if position < len(positions) else None
    if found is None:
        raise ValueError(
            f"--other-slot {position}: the module has {len(positions)} slot(s) with a token, and "
            "none is confirmed at this position (0 is the first)"
        )
    if found == tested:
        raise ValueError("--other-slot is the slot that the run tests; give another one")
    return found
