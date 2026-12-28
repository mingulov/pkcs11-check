"""Central secret-handling policy: values that must never appear in output.

Argv side (this module): :data:`SECRET_ARGV_FLAGS` names the pytest flags
whose values are secrets, and :func:`redact_secret_args` replaces those values
with ``<redacted>``. Every renderer of pytest args — diagnostics, fingerprints,
logs — must pass args through it. Env side: ``_REDACTED_ENV_KEYS`` in
``_run_state`` (fingerprint snapshots, diagnostics). Text side: :func:`hide_pins` for what a
module or a test process printed.

Leaf module by design (no framework imports): renderers anywhere in the
package can use it without import cycles.
"""

from __future__ import annotations

import re
from collections.abc import Collection, Mapping, Sequence
from contextlib import suppress
from typing import Any

#: pytest flags whose values are secrets (framework- or user-supplied).
SECRET_ARGV_FLAGS = frozenset({"--p11-pin", "--p11-so-pin", "--p11-wrap-key-value"})

#: Settings whose values are secrets. The variable of each has ``P11TEST_`` before the name.
SECRET_SETTINGS = ("pin", "so_pin", "other_pin", "other_so_pin", "wrap_key_value")


def redact_secret_args(args: Sequence[str]) -> list[str]:
    """Replace secret flag values with ``<redacted>``, preserving arg shape.

    Both ``--flag value`` and ``--flag=value`` forms are handled; a trailing
    bare secret flag (no value) is kept as-is. Token count and order are
    preserved so redacted command lines stay structurally reproducible.
    """
    redacted: list[str] = []
    redact_next = False
    for arg in args:
        if redact_next:
            redacted.append("<redacted>")
            redact_next = False
            continue
        flag, eq, _value = arg.partition("=")
        if eq and flag in SECRET_ARGV_FLAGS:
            redacted.append(f"{flag}=<redacted>")
            continue
        redacted.append(arg)
        if arg in SECRET_ARGV_FLAGS:
            redact_next = True
    return redacted


def _in_hexadecimal(data: bytes) -> list[str]:
    """How a dump shows ``data``: with or without spaces, in small or capital letters."""
    return [form for text in (data.hex(), data.hex(" ")) for form in (text, text.upper())]


def secret_values(env: Mapping[str, str], toml: Mapping[str, Any] | None = None) -> set[str]:
    """The PINs and keys of the user in the variables and in the settings file, also as a dump.

    One with less than four characters does not count: it is a part of nearly every text.
    """
    variables = {name.upper(): value for name, value in env.items()}
    found: set[str] = set()
    for name in SECRET_SETTINGS:
        for value in (variables.get(f"P11TEST_{name.upper()}"), (toml or {}).get(name)):
            if not isinstance(value, str) or len(value) < 4:
                continue
            found.add(value)
            if name != "wrap_key_value":
                found.update(_in_hexadecimal(value.encode("utf-8", "surrogateescape")))
                continue
            found.update((value.lower(), value.upper()))
            with suppress(ValueError):  # it should be hexadecimal digits
                found.update(_in_hexadecimal(bytes.fromhex(value)))
    return found


def hide_pins(text: str, secrets: Collection[str]) -> str:
    """``text`` with ``<redacted>`` instead of each of the ``secrets``.

    A module can print the PIN that it got, and its output goes into the reports. A short PIN of
    letters and digits only counts where no other letter or digit is beside it: 1234 is also a
    part of many numbers.

    All go in one pass, the longest first: one PIN can be a part of another one.
    """
    found = [secret for secret in secrets if secret in text]
    if not found:
        return text
    patterns = [
        rf"(?<![^\W_]){re.escape(secret)}(?![^\W_])"
        if len(secret) < 8 and secret.isalnum()
        else re.escape(secret)
        for secret in sorted(found, key=len, reverse=True)
    ]
    return re.sub("|".join(patterns), "<redacted>", text)


class HideInParts:
    """:func:`hide_pins` for the live output, which comes in parts that can end inside a PIN.

    The end of a part that could begin a PIN waits for the next part. All else is shown at once.
    """

    def __init__(self, secrets: Collection[str]) -> None:
        self._secrets = secrets
        self._in_bytes = [secret.encode("utf-8", "surrogateescape") for secret in secrets]
        self._held = b""

    def feed(self, part: bytes) -> bytes:
        """What to show now."""
        if not self._secrets:
            return part
        data = self._held + part
        cut = min(
            (
                len(data) - size
                for secret in self._in_bytes
                for size in range(1, len(secret))
                if data.endswith(secret[:size])
            ),
            default=len(data),
        )
        found = True
        while found:  # a whole PIN around this place stays in one piece
            found = False
            for secret in self._in_bytes:
                size = len(secret)
                at = data.find(secret, max(0, cut - size + 1), cut + size - 1)
                if at != -1:
                    cut, found = at, True
        self._held = data[cut:]
        return self._hide(data[:cut])

    def finish(self) -> bytes:
        """The rest, at the end of the output."""
        rest, self._held = self._held, b""
        return self._hide(rest)

    def _hide(self, data: bytes) -> bytes:
        text = data.decode("utf-8", "surrogateescape")
        return hide_pins(text, self._secrets).encode("utf-8", "surrogateescape")


def hide_pins_in(value: Any, secrets: Collection[str]) -> Any:
    """The same for each text in a record of a report. The names of its fields stay."""
    if isinstance(value, str):
        return hide_pins(value, secrets)
    if isinstance(value, dict):
        return {name: hide_pins_in(each, secrets) for name, each in value.items()}
    if type(value) in (list, tuple):
        return type(value)(hide_pins_in(each, secrets) for each in value)
    return value
