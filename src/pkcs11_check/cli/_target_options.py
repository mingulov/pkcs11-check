"""The ``--uri`` option: everything that is checked before a module is loaded."""

from __future__ import annotations

import typer
from pydantic_settings import EnvSettingsSource, TomlConfigSettingsSource

from pkcs11_check.config import P11TestConfig
from pkcs11_check.core.pkcs11_uri import URIError, format_pkcs11_uri, parse_pkcs11_uri

URI_HELP = "Select one token by PKCS#11 URI instead of --slot (see `info --show-uri`)"


def canonical_uri(ctx: typer.Context | None, uri: str) -> str:
    """Return the canonical form of ``--uri``, refusing it next to an explicit slot.

    No message repeats the value: a URI carries serial numbers, and a mistaken one
    may carry a PIN.
    """
    if _slot_is_explicit(ctx):
        raise typer.BadParameter(
            "--uri cannot be combined with --slot, P11TEST_SLOT or a slot in pkcs11_check.toml",
            param_hint="--uri",
        )
    try:
        return format_pkcs11_uri(parse_pkcs11_uri(uri))
    except URIError as exc:
        raise typer.BadParameter(str(exc), param_hint="--uri") from None


def _slot_is_explicit(ctx: typer.Context | None) -> bool:
    """True when a slot was given at all, zero included; the default 0 is not one."""
    if ctx is not None:
        source = ctx.get_parameter_source("slot")
        if source is not None and source.name != "DEFAULT":
            return True
    try:
        field = P11TestConfig.model_fields["slot"]
        value, _, _ = EnvSettingsSource(P11TestConfig).get_field_value(field, "slot")
        return value is not None or "slot" in TomlConfigSettingsSource(P11TestConfig)()
    except (OSError, ValueError):
        raise typer.BadParameter(
            "pkcs11_check.toml cannot be read, so a slot in it cannot be ruled out",
            param_hint="--uri",
        ) from None
