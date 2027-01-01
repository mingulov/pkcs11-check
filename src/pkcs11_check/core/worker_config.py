"""Read the list of independent provider targets given with ``--worker-config``.

Every ``[[worker]]`` names one target: a token that no other worker uses, usually with
its own provider configuration::

    [[worker]]
    id = "a"
    uri = "pkcs11:token=Testing"        # or: slot = 0
    env = { SOFTHSM2_CONF = "/lab/one.conf" }
    pin_env = "LAB_A_PIN"               # the variable that holds the PIN, never the PIN
    other_slot = 1                      # or a URI: a second token for the tests that use two
    other_pin_env = "LAB_A2_PIN"

This module makes no provider call. No message repeats a selector, a path or a value
from ``env``.
"""

from __future__ import annotations

import re
import tomllib
from collections.abc import Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from pkcs11_check.core._settings_text import settings_text
from pkcs11_check.core.pkcs11_uri import URIError, format_pkcs11_uri, parse_pkcs11_uri
from pkcs11_check.core.second_token import canonical_selector

_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}")
_ENV_NAME = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")
#: Variables of the tool, of pytest and of Python. A worker configures its provider only:
#: anything else could change which tests run or how a result is judged on one target.
_RESERVED = ("P11TEST_", "PKCS11_CHECK_", "PYTEST_", "PYTHON", "COVERAGE_")
_KEYS = {
    "id",
    "slot",
    "uri",
    "env",
    "pin_env",
    "so_pin_env",
    "independent",
    "other_slot",
    "other_pin_env",
    "other_so_pin_env",
}


class WorkerConfigError(ValueError):
    """The worker list cannot be used. The message is safe to print."""


@dataclass(frozen=True)
class WorkerTarget:
    """One target as the operator described it, before any provider was asked."""

    id: str
    slot: int | None = None
    uri: str | None = field(default=None, repr=False)
    env: Mapping[str, str] = field(default_factory=dict, repr=False)
    pin_env: str | None = None
    so_pin_env: str | None = None
    #: The operator's word that this target is separate although it cannot be told apart.
    independent: bool = False
    #: A second token for the tests that use two slots, see `core.second_token`.
    other_slot: str | None = field(default=None, repr=False)
    other_pin_env: str | None = None
    other_so_pin_env: str | None = None

    @property
    def pin_variables(self) -> tuple[str, ...]:
        """The variables that hold a PIN of this target."""
        names = (self.pin_env, self.so_pin_env, self.other_pin_env, self.other_so_pin_env)
        return tuple(name for name in names if name is not None)


def _text(value: Any, where: str) -> str:
    if not isinstance(value, str) or not value or "\0" in value:
        raise WorkerConfigError(f"{where} must be a non-empty string")
    return value


def _env_name(value: Any, where: str) -> str:
    name = _text(value, where)
    if not _ENV_NAME.fullmatch(name):
        raise WorkerConfigError(f"{where} must be the name of an environment variable")
    return name


def _environment(value: Any, where: str) -> dict[str, str]:
    if not isinstance(value, dict):
        raise WorkerConfigError(f"{where}: env must be a table of strings")
    seen: set[str] = set()
    for name, text in value.items():
        _env_name(name, f"{where}: each name in env")
        # Windows does not distinguish the case of variable names.
        folded = name.upper()
        if folded.startswith(_RESERVED):
            raise WorkerConfigError(
                f"{where}: env must not set {name}; it configures the test tool, not the provider"
            )
        if folded in seen:
            raise WorkerConfigError(f"{where}: env sets {name} twice")
        seen.add(folded)
        if not isinstance(text, str) or "\0" in text:
            raise WorkerConfigError(f"{where}: env value of {name} must be a string")
    return dict(value)


def _target(record: Any, position: int) -> WorkerTarget:
    where = f"worker {position}"
    if not isinstance(record, dict):
        raise WorkerConfigError(f"{where} must be a [[worker]] table")
    name = record.get("id")
    if not isinstance(name, str) or not _ID.fullmatch(name):
        raise WorkerConfigError(
            f"{where}: id must be 1 to 64 letters, digits, dots, dashes or underscores"
        )
    where = f"worker {name}"
    if unknown := sorted(set(record) - _KEYS):
        raise WorkerConfigError(f"{where}: unknown setting {unknown[0]!r}")
    if ("slot" in record) == ("uri" in record):
        raise WorkerConfigError(f"{where}: give exactly one of slot and uri")
    slot = record.get("slot")
    if "slot" in record and (type(slot) is not int or slot < 0):
        raise WorkerConfigError(f"{where}: slot must be a whole number from 0")
    uri = None
    if "uri" in record:
        try:
            uri = format_pkcs11_uri(parse_pkcs11_uri(_text(record["uri"], f"{where}: uri")))
        except URIError as exc:
            raise WorkerConfigError(f"{where}: {exc}") from None
    independent = record.get("independent", False)
    if type(independent) is not bool:
        raise WorkerConfigError(f"{where}: independent must be true or false")
    pins = {
        key: _env_name(record[key], f"{where}: {key}") if key in record else None
        for key in ("pin_env", "so_pin_env", "other_pin_env", "other_so_pin_env")
    }
    other_slot = None
    if "other_slot" in record:
        try:
            other_slot = canonical_selector(record["other_slot"])
        except ValueError as exc:
            raise WorkerConfigError(f"{where}: other_slot: {exc}") from None
    elif pins["other_pin_env"] or pins["other_so_pin_env"]:
        raise WorkerConfigError(
            f"{where}: other_pin_env and other_so_pin_env need other_slot, the token they are for"
        )
    return WorkerTarget(
        id=name,
        slot=slot,
        uri=uri,
        env=_environment(record.get("env", {}), where),
        independent=independent,
        other_slot=other_slot,
        **pins,
    )


def read_worker_config(path: Path) -> tuple[WorkerTarget, ...]:
    """Return every target of the list in its order, or raise ``WorkerConfigError``."""
    try:
        data = tomllib.loads(settings_text(path.read_bytes()))
    except OSError as exc:
        raise WorkerConfigError(f"cannot read the worker list: {exc.strerror}") from None
    except UnicodeDecodeError:
        raise WorkerConfigError("the worker list is not UTF-8 text") from None
    except RecursionError:
        raise WorkerConfigError("the worker list is nested too deeply") from None
    except tomllib.TOMLDecodeError as exc:
        # The parser's own text can quote the line, and with it a value.
        at = re.search(r"\(at (line \d+, column \d+|end of document)\)", str(exc))
        detail = f" at {at.group(1)}" if at else ""
        raise WorkerConfigError(f"the worker list is not valid TOML{detail}") from None
    if unknown := sorted(set(data) - {"worker"}):
        raise WorkerConfigError(f"unknown setting {unknown[0]!r} outside of [[worker]]")
    records = data.get("worker")
    if not isinstance(records, list) or not records:
        raise WorkerConfigError("the worker list needs at least one [[worker]] table")
    targets = tuple(_target(record, n) for n, record in enumerate(records, start=1))
    names = [target.id.casefold() for target in targets]
    for target in targets:
        if names.count(target.id.casefold()) > 1:
            raise WorkerConfigError(f"worker {target.id}: id is used more than once")
    _require_one_spelling(targets)
    return targets


def _require_one_spelling(targets: tuple[WorkerTarget, ...]) -> None:
    """On Windows two spellings are one variable, and a worker would get the value of another."""
    first: dict[str, tuple[str, str]] = {}
    for target in targets:
        for name in (*target.env, *target.pin_variables):
            spelling, owner = first.setdefault(name.upper(), (name, target.id))
            if name != spelling:
                raise WorkerConfigError(
                    f"worker {target.id}: {name} is written {spelling} in worker {owner}; "
                    "use one spelling"
                )
