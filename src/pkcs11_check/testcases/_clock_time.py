"""The time that a token with a clock gives out.

PKCS#11 v3.2 uses the same words for ``utcTime`` of CK_TOKEN_INFO and for CKA_VALUE of a clock
object: "a character-string of length 16, represented in the format YYYYMMDDhhmmssxx (4 characters
for the year; 2 characters each for the month, the day, the hour, the minute, and the second; and
2 additional reserved '0' characters)".
"""

from __future__ import annotations

from pkcs11_check.classification import fail_as

_LENGTH = 16
#: Name, position and range of each part. A leap second has the number 60.
_PARTS = (
    ("month", 4, 1, 12),
    ("day", 6, 1, 31),
    ("hour", 8, 0, 23),
    ("minute", 10, 0, 59),
    ("second", 12, 0, 60),
)


def what_is_wrong(time: bytes) -> str:
    """Why ``time`` does not have the format, or "" if it does."""
    if len(time) != _LENGTH:
        return f"it has {len(time)} bytes and not {_LENGTH}"
    if not time.isdigit():
        return "not each character is a digit"
    for name, start, low, high in _PARTS:
        if not low <= int(time[start : start + 2]) <= high:
            return f"{int(time[start : start + 2])} is no {name}"
    if time[-2:] != b"00":
        return "the two reserved characters at the end are not '0'"
    return ""


def fail_unless_time(time: bytes, *, label: str, operation: str) -> None:
    if wrong := what_is_wrong(time):
        fail_as(
            "wrong_result",
            kind="metadata",
            label=label,
            operation=operation,
            inherit_mechanism=False,
            expected="YYYYMMDDhhmmss00",
            actual=repr(time),
            summary=f"{label} is {time!r}, which is no time in the format YYYYMMDDhhmmssxx: "
            f"{wrong}",
        )
