"""For own tests with numbers that hold for one version of the downloaded vectors."""

from __future__ import annotations

import tomllib

import pytest

from pkcs11_check.testcases.data import SOURCES_TOML, read_fetched_versions, resolve_data_dir


def skip_unless_pinned(source: str) -> None:
    """Skip if the local copy of ``source`` is missing, or older or newer than the pinned one."""
    with SOURCES_TOML.open("rb") as file:
        pinned = tomllib.load(file)[source]["commit"]
    fetched = read_fetched_versions(resolve_data_dir()).get(source, {}).get("commit")
    if fetched != pinned:
        pytest.skip(f"not the pinned {source} vectors (run `pkcs11-check fetch-data {source}`)")
