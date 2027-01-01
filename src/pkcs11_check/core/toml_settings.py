"""The settings file as it is, without the library that checks it."""

from __future__ import annotations

import tomllib
from pathlib import Path
from typing import Any

from pkcs11_check.core._settings_text import settings_text

TOML_FILENAME = "pkcs11_check.toml"


def read_toml_settings(path: Path | None = None) -> dict[str, Any]:
    """Best-effort read of top-level TOML settings (``{}`` when absent/broken).

    A broken file is not reported here: `load_config` came first and did that.
    """
    target = path if path is not None else Path(TOML_FILENAME)
    try:
        data = tomllib.loads(settings_text(target.read_bytes()))
    except (OSError, ValueError):
        return {}
    return data
