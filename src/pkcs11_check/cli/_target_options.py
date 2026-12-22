"""Recognize explicit ordinal sources before resolving an optional local URI."""

from __future__ import annotations

from typing import TYPE_CHECKING

from pydantic import TypeAdapter
from pydantic_settings import EnvSettingsSource, TomlConfigSettingsSource

from pkcs11_check.config import P11TestConfig
from pkcs11_check.core.pkcs11_uri import parse_pkcs11_uri
from pkcs11_check.core.target_selection import TargetSelector

if TYPE_CHECKING:
    import typer


def cli_target_request(ctx: typer.Context, uri: str | None) -> TargetSelector:
    """Apply CLI > env > TOML to slots but never let a URI hide an explicit ordinal."""
    source = ctx.get_parameter_source("slot")
    value: object = None
    explicit = source is not None and source.name != "DEFAULT"
    if explicit:
        value = ctx.params.get("slot")
    else:
        try:
            slot_field = P11TestConfig.model_fields["slot"]
            value, _, _ = EnvSettingsSource(P11TestConfig).get_field_value(slot_field, "slot")
            explicit = value is not None
            if not explicit:
                config = TomlConfigSettingsSource(P11TestConfig)()
                explicit = "slot" in config
                value = config.get("slot")
        except (OSError, ValueError):
            raise ValueError("Invalid target configuration") from None
    if uri is not None:
        if explicit:
            raise ValueError("--uri and an explicit slot are mutually exclusive")
        return TargetSelector(uri=parse_pkcs11_uri(uri))
    if not explicit:
        return TargetSelector()
    try:
        if type(value) is bool:
            raise ValueError
        slot = TypeAdapter(int).validate_python(value)
        if not 0 <= slot <= 2**31 - 1:
            raise ValueError
    except ValueError:
        raise ValueError("Slot index must be a nonnegative integer in range") from None
    return TargetSelector(slot=slot)
