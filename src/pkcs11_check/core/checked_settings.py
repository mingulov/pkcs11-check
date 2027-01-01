"""Settings that one process of a run has checked, for the other processes of the run.

Every test process needs the merged settings, and all of them find the same: the command line, the
environment and the file do not change during a run. Checking them takes longer than most test
files, because the library that does it is large. So the first process that needs them writes the
result down, and the others read it.

The result has no PIN in it. Each process takes those from where they are: the command line or the
environment. With a PIN in the file, or with a key or a command, which may have a PIN in it, each
process checks the settings itself.
"""

from __future__ import annotations

import contextlib
import hashlib
import json
import os
import tempfile
from collections.abc import Mapping
from pathlib import Path
from types import SimpleNamespace
from typing import TYPE_CHECKING, Any, cast

from pkcs11_check import __version__
from pkcs11_check.core.toml_settings import TOML_FILENAME

if TYPE_CHECKING:
    from pydantic import SecretStr

    from pkcs11_check.config import P11TestConfig

#: The folder of the run for these results. Only the test processes of a run have it.
FOLDER_ENV = "PKCS11_CHECK_CHECKED_SETTINGS"

_PREFIX = "P11TEST_"
_PINS = ("pin", "other_pin", "other_so_pin", "so_pin")
#: With one of these nothing is written down.
_NEVER_WRITTEN = (
    "wrap_key_value",
    "external_provision_cmd",
    "lost_connection_cmd",
    "restore_connection_cmd",
)


class Secret:
    """A PIN or a key that shows itself only when asked, as ``SecretStr`` of the settings."""

    __slots__ = ("_value",)

    def __init__(self, value: str) -> None:
        self._value = value

    def get_secret_value(self) -> str:
        return self._value

    def __len__(self) -> int:
        return len(self._value)

    def __eq__(self, other: object) -> bool:
        return isinstance(other, Secret) and other._value == self._value

    def __hash__(self) -> int:
        return hash(self._value)

    def __str__(self) -> str:
        return "**********" if self._value else ""

    def __repr__(self) -> str:
        return f"Secret({str(self)!r})"


def _pins(given: Mapping[str, Any], env: Mapping[str, str]) -> dict[str, Secret | None] | None:
    """The PINs as the check would return them; None if it would refuse one."""
    found: dict[str, Secret | None] = {}
    for name in _PINS:
        value = given[name] if name in given else env.get(name)
        if value is None or (value == "" and name != "so_pin"):
            found[name] = None
            continue
        if not isinstance(value, str):
            return None
        try:
            found[name] = Secret(value.encode("utf-8", "surrogateescape").decode("utf-8"))
        except UnicodeError:
            return None
    return found


def _place(
    module: Path | str, given: Mapping[str, Any]
) -> tuple[Path, dict[str, Secret | None]] | None:
    """Where the result for these settings is, and the PINs; None without such a place."""
    folder = os.environ.get(FOLDER_ENV)
    if not folder:
        return None
    env = {
        name[len(_PREFIX) :].lower(): value
        for name, value in os.environ.items()
        if name.upper().startswith(_PREFIX)
    }
    try:
        text = Path(TOML_FILENAME).read_bytes()
    except FileNotFoundError:
        text = b""
    except OSError:
        return None
    if (pins := _pins(given, env)) is None:
        return None
    asked = {
        "version": __version__,
        "folder": os.getcwd(),
        "module": str(module),
        "given": {name: repr(value) for name, value in given.items() if name not in _PINS},
        "env": {name: value for name, value in env.items() if name not in _PINS},
        "file": hashlib.sha256(text).hexdigest(),
    }
    digest = hashlib.sha256(json.dumps(asked, sort_keys=True).encode()).hexdigest()
    return Path(folder, f"settings-{digest[:40]}.json"), pins


def _find(module: Path | str, given: Mapping[str, Any]) -> P11TestConfig | None:
    """The settings if a process of this run has checked the same ones, else None."""
    if (place := _place(module, given)) is None:
        return None
    path, pins = place
    try:
        known = json.loads(path.read_text(encoding="utf-8"))
        paths = {name: Path(text) for name, text in known["paths"].items()}
        # Everything that reads the settings only reads attributes.
        return cast("P11TestConfig", SimpleNamespace(**known["values"], **paths, **pins))
    except (OSError, ValueError, KeyError, TypeError, AttributeError):
        return None


def _shown(pin: Secret | SecretStr | None) -> str | None:
    return None if pin is None else pin.get_secret_value()


def _remember(module: Path | str, given: Mapping[str, Any], settings: P11TestConfig) -> None:
    """Write down what the check of these settings gave. A failure only costs time."""
    if (place := _place(module, given)) is None:
        return
    path, pins = place
    # The checked values tell it, also if the file has another encoding or a name with escapes.
    if any(getattr(settings, name) for name in _NEVER_WRITTEN):
        return
    values: dict[str, Any] = {}
    paths: dict[str, str] = {}
    for name in type(settings).model_fields:
        value = getattr(settings, name)
        if name in pins:
            if _shown(value) != _shown(pins[name]):
                return  # it is from the file: the next process checks the settings too
        elif isinstance(value, Path):
            paths[name] = str(value)
        else:
            values[name] = value
    with contextlib.suppress(OSError, TypeError, ValueError):
        text = json.dumps({"values": values, "paths": paths})
        handle, written = tempfile.mkstemp(dir=path.parent, prefix="settings-", suffix=".tmp")
        with os.fdopen(handle, "w", encoding="utf-8") as file:
            file.write(text)
        os.replace(written, path)


def load_settings(module: Path | str, **given: Any) -> P11TestConfig:
    """``config_layers.load_config``, which a process of this run may have done already."""
    if (known := _find(module, given)) is not None:
        return known
    from pkcs11_check.config_layers import load_config

    settings = load_config(module, **given)
    _remember(module, given, settings)
    return settings
