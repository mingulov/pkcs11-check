"""Credential-free execution for the exact dedicated read-only shard scope."""

from __future__ import annotations

import os
from collections.abc import Iterator, Sequence
from contextlib import contextmanager
from pathlib import Path

from pkcs11_check.testcases.characterization import probe_files

PUBLIC_PROFILE_PYTEST_ARGS = ("--p11-pin=", "--p11-so-pin=")
_PIN_KEYS = frozenset({"P11TEST_PIN", "P11TEST_SO_PIN"})


def is_public_profile_plan(eligible: Sequence[str], root: Path) -> bool:
    """No additional plan format: strict portable membership binds the scope."""
    files = {nodeid.partition("::")[0] for nodeid in eligible}
    reserved = {"characterization", "characterization_disposable"}
    if not any(file.partition("/")[0] in reserved for file in files):
        return False
    allowed = {file.relative_to(root).as_posix() for file in probe_files(root)}
    if not files <= allowed:
        raise ValueError("Profile shard plans cannot include ordinary or disposable cases.")
    return True


@contextmanager
def public_profile_credentials() -> Iterator[None]:
    """Suppress both PIN settings before native census/collection/dispatch."""
    prior = {key: value for key, value in os.environ.items() if key.upper() in _PIN_KEYS}
    for key in prior:
        del os.environ[key]
    os.environ.update(dict.fromkeys(_PIN_KEYS, ""))
    try:
        yield
    finally:
        for key in _PIN_KEYS:
            os.environ.pop(key, None)
        os.environ.update(prior)
