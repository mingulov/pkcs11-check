"""Bounded public metadata schedule shared by host, worker and journal replay."""

import re
from collections.abc import Sequence

MAX_PREFIX = 16
MAX_TARGETS = 12
JOURNAL_V1 = "pkcs11-check/active-journal/1"
JOURNAL_NAMED = "pkcs11-check/active-journal/2"
RECEIPT_V1 = "pkcs11-check/active-receipts/1"
RECEIPT_NAMED = "pkcs11-check/active-receipts/2"


class UnsupportedJournalVersionError(ValueError):
    """Unknown schedules must never be treated as old inventory prefixes."""


def validate_targets(value: object) -> tuple[int, ...]:
    if not isinstance(value, (list, tuple)) or not 1 <= len(value) <= MAX_TARGETS:
        raise ValueError("Choose 1 to 12 explicit metadata IDs.")
    if any(type(n) is not int or not 0 <= n < 2**64 for n in value) or len(set(value)) != len(
        value
    ):
        raise ValueError("Metadata targets must be distinct unsigned IDs.")
    return tuple(value)


def valid_limit(limit: int, targets: Sequence[int] | None) -> None:
    if type(limit) is not int or not 0 <= limit <= MAX_PREFIX:
        raise ValueError("Mechanism information limit must be 0..16.")
    if targets is not None and len(validate_targets(targets)) != limit:
        raise ValueError("Named schedule must bind its exact target count.")


def choose(
    mechanisms: Sequence[int] | None, limit: int, *, targets: Sequence[int] | None = None
) -> list[int]:
    valid_limit(limit, targets)
    if targets is None:
        return list(dict.fromkeys(mechanisms or ()))[:limit]
    advertised = set(mechanisms or ())
    return [n for n in targets if n in advertised]


def encode(limit: int, targets: Sequence[int] | None) -> str:
    valid_limit(limit, targets)
    return str(limit) if targets is None else "ids:" + ",".join(format(n, "x") for n in targets)


def decode(text: str) -> tuple[int, tuple[int, ...] | None]:
    if re.fullmatch(r"0|[1-9][0-9]?", text):
        limit = int(text)
        valid_limit(limit, None)
        return limit, None
    if len(text) > 4 + MAX_TARGETS * 17 or not text.startswith("ids:"):
        raise ValueError("Unknown metadata schedule.")
    words = text[4:].split(",")
    if len(words) > MAX_TARGETS or not all(
        re.fullmatch(r"0|[1-9a-f][0-9a-f]{0,15}", w) for w in words
    ):
        raise ValueError("Invalid metadata schedule.")
    targets = validate_targets(tuple(int(w, 16) for w in words))
    return len(targets), targets
