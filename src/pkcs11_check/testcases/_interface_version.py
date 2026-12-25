"""Versions of the standard that a function table may name."""

from __future__ import annotations

from pkcs11_check.core.loader import SUPPORTED_INTERFACES

_KNOWN = frozenset(SUPPORTED_INTERFACES) - {"auto"}
# Version 2.1 is minor 1 or 10, and 2.01 is minor 1.
_OLDER = frozenset({"2.0", "2.1", "2.10", "2.11", "2.20", "2.30"})


def is_older_version(version: str) -> bool:
    """Whether the standard had this version before 2.40."""
    return version in _OLDER


def check_interface_version(version: str) -> None:
    """Fail on a version that the standard never had.

    An older one is a finding only once, in ``test_cryptoki_version_at_least_240``.
    """
    assert version in _KNOWN or is_older_version(version), f"Unexpected version: {version}"
