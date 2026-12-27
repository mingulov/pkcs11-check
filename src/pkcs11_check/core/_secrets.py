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


def secret_values(env: Mapping[str, str], toml: Mapping[str, Any] | None = None) -> set[str]:
    """The PINs and keys of the user in the variables and in the settings file.

    One with less than four characters does not count: it is a part of nearly every text.
    """
    variables = {name.upper(): value for name, value in env.items()}
    values = [variables.get(f"P11TEST_{name.upper()}") for name in SECRET_SETTINGS]
    values += [(toml or {}).get(name) for name in SECRET_SETTINGS]
    return {value for value in values if isinstance(value, str) and len(value) >= 4}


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


def hide_pins_in(value: Any, secrets: Collection[str]) -> Any:
    """The same for each text in a record of a report. The names of its fields stay."""
    if isinstance(value, str):
        return hide_pins(value, secrets)
    if isinstance(value, dict):
        return {name: hide_pins_in(each, secrets) for name, each in value.items()}
    if type(value) in (list, tuple):
        return type(value)(hide_pins_in(each, secrets) for each in value)
    return value
