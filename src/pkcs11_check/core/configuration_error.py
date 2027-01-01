"""The error for a mistake in the settings, without the library that checks them."""

from __future__ import annotations


class ConfigurationError(ValueError):
    """A mistake in the settings, in one line that never repeats a value: it may be a PIN."""
