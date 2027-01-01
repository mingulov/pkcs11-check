"""The settings file as it is, without the library that checks it."""

from __future__ import annotations

import tomllib
from pathlib import Path
from typing import Any

TOML_FILENAME = "pkcs11_check.toml"


def read_toml_settings(path: Path | None = None) -> dict[str, Any]:
    """Best-effort read of top-level TOML settings (``{}`` when absent/broken).

    A broken file is not reported here: `load_config` came first and did that.
    """
    target = path if path is not None else Path(TOML_FILENAME)
    try:
        with open(target, "rb") as fh:
            data = tomllib.load(fh)
    except (OSError, ValueError):
        return {}
    return dict(data) if isinstance(data, dict) else {}
